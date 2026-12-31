//! A pairing code made on one network, end to end over real links (ndn-rs pairing.md §6.1,
//! ndn-link §8.1, §8.6): the admin laptop runs `/home/bob`'s CA, makes a member code naming its
//! own link socket; a phone with an empty PIB dials it first by the code, adopts the namespace,
//! dials the laptop by key for its enrollment, asks, and the person approves on the laptop. The
//! code is used the moment the phone redeems it, so the phone fetches its decision and its
//! certificate over an enrollment link that the CA keeps for the phone's own request alone: the
//! one whose challenge named the phone's link key.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::roles::Role;
use ndn_cert::{PolicyInput, RequestStore};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_quic::{KeyFingerprint, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_link::{
    ConfiguredEndpoints, EngineFaces, HostCandidates, LinkHints, LinkSetup, LinkTrust, Links,
    OwnMembership, PairingCodes,
};
use ndn_namespace::ca_host::{CaHost, CaHostConfig, CaKey, PreparedCa, RoleLifetimes};
use ndn_namespace::pair::ca::{PairRequest, PairingPolicy, SystemResolver};
use ndn_namespace::pair::join::{
    Dialing, FirstDialing, JoinRequest, Joined, PairLinks, RelayDial, join,
};
use ndn_namespace::{
    Activation, KeyVault, Participant, ParticipantParts, PendingEnrollInfo, PibContextStore,
};
use ndn_packet::{Data, Name};
use ndn_security::keeper::KeyStore;
use ndn_security::{
    Certificate, FilePib, KeyUnavailable, Keyring, PibError, SecurityManager, SecurityProfile,
    Signer,
};
use tokio_util::sync::CancellationToken;

mod common;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

const DAYS: u64 = 24 * 3600;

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
    /// The certificate it knows of any key it is asked about.
    known: Option<Certificate>,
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
        self.known.clone()
    }
}

/// An engine with a security manager of its own, the content store off (every fetch reaches
/// its producer).
async fn engine() -> (ForwarderEngine, ShutdownHandle, Arc<SecurityManager>) {
    engine_with(SecurityProfile::Disabled).await
}

/// [`engine`], validating by `profile`.
async fn engine_with(
    profile: SecurityProfile,
) -> (ForwarderEngine, ShutdownHandle, Arc<SecurityManager>) {
    let mgr = Arc::new(SecurityManager::new());
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(profile)
        .security(Arc::clone(&mgr))
        .build()
        .await
        .expect("engine builds");
    engine.cs().set_admit(false);
    engine.cs().set_serve(false);
    (engine, shutdown, mgr)
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Links on `engine` with link key `key`, listening at `bind` when given (port 0: any): the
/// links and the address their socket is bound to.
fn links(
    engine: &ForwarderEngine,
    key: Arc<dyn LinkKeySource>,
    trust: Trust,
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
            peers: Vec::new(),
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
        &tokio_util::task::TaskTracker::new(),
    );
    (links, bound)
}

/// Bob's admin laptop: `/home/bob`'s root and CA (confirming every member), serving on its
/// engine, its links on its admin device's key giving them the CA's pairing codes.
struct Laptop {
    host: CaHost,
    links: Arc<Links>,
    p: Participant,
    /// `/home/bob`'s CA certificate then its anchor: the issuers a device of it shows.
    issuers: Vec<Bytes>,
    kept: Kept,
    _shutdown: ShutdownHandle,
}

/// What the laptop's host starts from again.
#[derive(Clone)]
struct Kept {
    context: Arc<ndn_security::SignedTrustContext>,
    device_key: Name,
    /// Its certificate, the CA's and the anchor.
    chain: Vec<Bytes>,
}

/// Asks no secret: the laptop's root is in a `file` store.
struct NoSecrets;

#[async_trait::async_trait]
impl ndn_namespace::root::SecretSource for NoSecrets {
    async fn secret(
        &self,
        _: &ndn_namespace::root::SecretRequest,
    ) -> Result<ndn_cert::RootSecret, ndn_namespace::root::RootError> {
        Err(ndn_namespace::root::RootError::new(
            ndn_cert::report::code::SECRET_UNAVAILABLE,
            "no secret in this test",
        ))
    }
}

/// `/home/bob` made as a host makes a namespace (`root::init`): its root in a `file` store, its
/// person encryption key listed.
async fn laptop(dir: &Path, cancel: &CancellationToken) -> Laptop {
    laptop_with(dir, false, cancel).await
}

/// [`laptop`], where a recovery was made (`recovered`) that lets devices ask again.
async fn laptop_with(dir: &Path, recovered: bool, cancel: &CancellationToken) -> Laptop {
    use ndn_namespace::root::init::{InitNamespace, InitRequest, RootStoreChoice, init};
    let made = init(
        InitRequest {
            pib_dir: dir.to_path_buf(),
            namespace: InitNamespace::Named(n("/home/bob")),
            device: "desk".into(),
            force: false,
            stated: PolicyInput {
                approval_roles: Some(vec!["admin".into(), "node".into(), "member".into()]),
                approval_requires_invite: Some(true),
                ..Default::default()
            },
            root: RootStoreChoice::File,
            keeper: None,
            key_store: Some(KeyStore::File),
        },
        &NoSecrets,
    )
    .await
    .expect("namespace init")
    .persisted;
    if recovered {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        ndn_cert::asked_again::open_after_recovery(dir, &n("/home/bob"), 1, None, now).unwrap();
    }
    let chain = [&made.device_cert, &made.ca_cert, &made.init.anchor];
    let kept = Kept {
        context: Arc::clone(&made.init.context),
        device_key: made.device_key.clone(),
        chain: chain.map(|c| c.data_wire().unwrap()).to_vec(),
    };
    start_laptop(dir, kept, cancel).await
}

/// The laptop's host started, over what `dir` keeps.
async fn start_laptop(dir: &Path, kept: Kept, cancel: &CancellationToken) -> Laptop {
    let pib = FilePib::open(dir, None).unwrap();
    let cfg = CaHostConfig {
        identity: n("/home/bob/CA"),
        prefix: n("/home/bob"),
        key: CaKey::Pib {
            pib_root: dir.to_path_buf(),
        },
        lifetimes: RoleLifetimes::uniform(Duration::from_secs(90 * DAYS)),
        renewable: vec![Role::Admin, Role::Member, Role::Node],
        approval: PolicyInput::default(),
        approval_request_ttl: Duration::from_secs(7 * DAYS),
        challenges: Vec::new(),
        require_attestation: None,
        emit_attestations: false,
        pairing: PairingPolicy::default(),
        info: "bob's CA".into(),
    };
    let prepared = PreparedCa::prepare(cfg, Arc::new(PibContextStore::new(dir)), None, None)
        .await
        .expect("CA prepares");
    let (engine, shutdown, _) = engine().await;
    let host = prepared
        .start(&engine, cancel.child_token())
        .expect("CA starts");
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::clone(&kept.context)).unwrap();
    let ca_keys: Vec<OwnMembership> = host
        .own_membership()
        .map(|m| OwnMembership {
            namespace: m.namespace.clone(),
            chain: m.chain.clone(),
            signer: Arc::clone(&m.signer),
        })
        .into_iter()
        .collect();
    let chain = kept.chain.clone();
    let issuers = chain[1..].to_vec();
    let signer = pib.get_signer(&kept.device_key).unwrap();
    let key: Arc<dyn LinkKeySource> = Arc::new(LinkKey::from_signer(signer).unwrap());
    let links = links(
        &engine,
        key,
        Trust {
            keyring,
            chain,
            ca_keys,
            known: None,
        },
        Some(loopback()),
        cancel,
    )
    .0;
    links.set_pairing_codes(Arc::new(host.pairing().clone()) as Arc<dyn PairingCodes>);
    let p = Participant::new(ParticipantParts {
        engine,
        keyring: Arc::new(Keyring::new()),
        store: Arc::new(PibContextStore::new(dir)),
        publisher: None,
        own_certs: None,
        sync: None,
        cas: Vec::new(),
        words: Default::default(),
    });
    Laptop {
        host,
        links,
        p,
        issuers,
        kept,
        _shutdown: shutdown,
    }
}

/// A phone: an empty PIB, its own engine, links on a fresh link key that no certificate names.
struct Phone {
    p: Participant,
    vault: Vault,
    links: Arc<Links>,
    /// Where its link socket is bound, when it listens.
    bound: Option<SocketAddr>,
    _shutdown: ShutdownHandle,
}

async fn phone(dir: &Path, cancel: &CancellationToken) -> Phone {
    joiner(dir, None, cancel).await
}

/// [`phone`], its links listening at `bind` when given.
async fn joiner(dir: &Path, bind: Option<SocketAddr>, cancel: &CancellationToken) -> Phone {
    joiner_with(dir, bind, SecurityProfile::Disabled, cancel).await
}

/// [`joiner`], its engine validating by `profile`.
async fn joiner_with(
    dir: &Path,
    bind: Option<SocketAddr>,
    profile: SecurityProfile,
    cancel: &CancellationToken,
) -> Phone {
    let (engine, shutdown, mgr) = engine_with(profile).await;
    // It keeps its link key: what it asked for by a link that broke is still its own.
    let kept = dir.join("link-key");
    let seed: [u8; 32] = match std::fs::read(&kept) {
        Ok(seed) => seed.try_into().unwrap(),
        Err(_) => {
            let mut seed = [0; 32];
            getrandom::getrandom(&mut seed).unwrap();
            std::fs::write(&kept, seed).unwrap();
            seed
        }
    };
    let link_key = ndn_security::Ed25519Signer::from_seed(&seed, n("/phone/link/KEY/1"));
    let key: Arc<dyn LinkKeySource> = Arc::new(LinkKey::from_signer(Arc::new(link_key)).unwrap());
    let (links, bound) = links(
        &engine,
        key,
        Trust {
            keyring: Arc::clone(mgr.keyring()),
            chain: Vec::new(),
            ca_keys: Vec::new(),
            known: None,
        },
        bind,
        cancel,
    );
    let root = dir.join("pib");
    let p = Participant::new(ParticipantParts {
        engine,
        keyring: Arc::clone(mgr.keyring()),
        store: Arc::new(PibContextStore::new(&root)),
        publisher: None,
        own_certs: None,
        sync: None,
        cas: Vec::new(),
        words: Default::default(),
    });
    Phone {
        p,
        vault: Vault { root },
        links,
        bound,
        _shutdown: shutdown,
    }
}

/// [`PairLinks`] over a device's real links, as a daemon's: the first contact by
/// `LinkHints::dial_first`, the CA's device by its key, the links made again once enrolled.
struct RealPairLinks {
    links: Arc<Links>,
    hints: LinkHints,
}

impl PairLinks for RealPairLinks {
    fn dial_first<'a>(
        &'a self,
        ca_prefix: &'a Name,
        addr: SocketAddr,
        within: Duration,
    ) -> FirstDialing<'a> {
        self.hints.dial_first(ca_prefix, addr, within)
    }

    fn undial_first(&self, _: &Name, key: [u8; 32]) {
        self.links
            .undial_by_key(KeyFingerprint(key), "the first contact is taken down");
    }

    fn dial_enrollment<'a>(&'a self, relay: &'a RelayDial, within: Duration) -> Dialing<'a> {
        Box::pin(async move {
            self.links
                .dial_by_key(
                    KeyFingerprint(relay.key),
                    relay.device.clone(),
                    relay.addrs.clone(),
                    within,
                    vec![relay.namespace.clone()],
                )
                .await
                .map_err(|detail| detail.text)
        })
    }

    fn relink(&self, _: &RelayDial) {
        self.links.identities_changed();
    }

    fn undial_enrollment(&self, relay: &RelayDial) {
        self.links.undial_by_key(
            KeyFingerprint(relay.key),
            "the enrollment link is taken down: the pairing failed",
        );
    }

    fn link_fingerprint(&self) -> Option<[u8; 32]> {
        self.links.key_fingerprint().map(|key| key.0)
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        self.links.listen_endpoints()
    }
}

/// The laptop makes a `role` code for `device` whose first contact and relay is `own` (a
/// device's link hint); `joiner` pairs by it, and the person decides the six digits on the
/// laptop with `decision`, the approval showing the requested role: what the join ends with,
/// over the enrollment link its request keeps.
async fn pair(
    laptop: &Laptop,
    joiner: &Phone,
    role: Role,
    device: &str,
    own: ndn_pair_code::LinkHint,
    decision: ndn_cert::Decision,
    cancel: &CancellationToken,
) -> Result<Joined, ndn_cert::report::TrustRefusal> {
    let made = laptop
        .host
        .pairing()
        .make(
            &PairRequest {
                role: Some(role),
                device: Some(device.into()),
                created_by: "uid 1000 (bob)".into(),
                own: Some(own),
                ..PairRequest::default()
            },
            &SystemResolver,
        )
        .await
        .expect("a code is made");
    assert_eq!(made.role, role);

    let host = RealPairLinks {
        hints: LinkHints::new(Arc::clone(&joiner.links)),
        links: Arc::clone(&joiner.links),
    };
    let (shown_tx, mut shown_rx) = tokio::sync::mpsc::unbounded_channel();
    let on_code = move |pending: &PendingEnrollInfo| {
        let _ = shown_tx.send(pending.clone());
    };
    let request = JoinRequest {
        code: made.code.clone(),
        device: None,
    };
    // The CA's record is signed by a namespace the joiner does not have yet: its prefix is
    // carried in transit for the length of the join, as ndn-fwd's and ndn-agent's joins do.
    let read = ndn_namespace::pair::join::read_code(&made.code).expect("the code reads");
    let hint = ndn_pair_code::hint_prefix(&read.code.device);
    joiner.p.engine().transit().add(&hint, || {});
    let joining = join(
        &joiner.p,
        &joiner.vault,
        &host,
        &SystemResolver,
        &request,
        &on_code,
        cancel,
    );
    tokio::pin!(joining);
    // A join that ends before it shows the six digits ends the pairing with what it says.
    let shown = tokio::select! {
        joined = &mut joining => return joined,
        shown = tokio::time::timeout(Duration::from_secs(60), shown_rx.recv()) => shown,
    };
    let store = laptop.host.approvals().expect("approvals").clone();
    let deciding = async {
        let shown = shown
            .ok()
            .flatten()
            .expect("the joiner shows the six digits");
        assert!(
            !laptop.host.pairing().code_open_for(&n("/home/bob")),
            "the code is used once redeemed: the decision travels over the request's own link"
        );
        let asked = store
            .find_pending(&shown.code)
            .expect("the request is pending at the laptop");
        assert_eq!(
            asked.role.as_deref(),
            Some(role.as_str()),
            "the approval shows the requested role"
        );
        ndn_namespace::approver::decide(
            &laptop.p,
            std::slice::from_ref(&store),
            || Ok(Vec::new()),
            &shown.code,
            decision,
            "uid 1000 (bob)",
        )
        .await
        .expect("the person decides on the laptop");
    };
    let (joined, ()) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(joining, deciding)
    })
    .await
    .expect("the pairing ends within two minutes");
    joined
}

/// The admin laptop makes a member code naming its own link socket; the phone pairs by it.
async fn pair_and_decide(
    decision: ndn_cert::Decision,
) -> Result<Joined, ndn_cert::report::TrustRefusal> {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let laptop_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let phone = phone(phone_dir.path(), &cancel).await;
    let own = LinkHints::new(Arc::clone(&laptop.links))
        .hint()
        .expect("the laptop listens: it has a link hint");
    let joined = pair(
        &laptop,
        &phone,
        Role::Member,
        "phone",
        own,
        decision,
        &cancel,
    )
    .await;
    cancel.cancel();
    joined
}

/// The node a node code enrolled, as its daemon runs it: links on its enrolled key showing its
/// certificate and the namespace's issuers, listening, with the context it adopted, linked to
/// the laptop when `to_laptop` (a relay of the namespace), else to no one (a device of it that
/// carries nothing to the CA).
async fn relay_of(
    laptop: &Laptop,
    node: &Phone,
    key: &Name,
    bind: SocketAddr,
    to_laptop: bool,
    cancel: &CancellationToken,
) -> (Arc<Links>, ShutdownHandle, SocketAddr) {
    let pib = node.vault.pib().unwrap();
    let signer = pib.get_signer(key).unwrap();
    let cert = node
        .vault
        .issued_certificate(key)
        .unwrap()
        .expect("the node keeps its issued certificate");
    let mut chain = vec![cert];
    chain.extend(laptop.issuers.iter().cloned());
    let (engine, shutdown, _) = engine().await;
    let (links, bound) = links(
        &engine,
        Arc::new(LinkKey::from_signer(signer).unwrap()),
        Trust {
            keyring: Arc::clone(node.p.keyring()),
            chain,
            ca_keys: Vec::new(),
            known: None,
        },
        Some(bind),
        cancel,
    );
    if to_laptop {
        let to = LinkHints::new(Arc::clone(&laptop.links)).hint().unwrap();
        links
            .dial_by_key(
                KeyFingerprint(to.key),
                Some(n("/home/bob/admin/desk")),
                to.candidates.iter().map(|c| c.addr).collect(),
                Duration::from_secs(20),
                vec![n("/home/bob")],
            )
            .await
            .expect("the node links to the laptop");
    }
    (links, shutdown, bound.expect("the node listens"))
}

/// R32: a node code enrols `/home/bob/node/relay`, which then relays as any node does: a phone
/// whose code's first contact and relay is that node pairs through it over real links, never
/// dialling the laptop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_paired_by_a_node_code_relays_a_phones_pairing_over_real_links() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let laptop_dir = tempfile::tempdir().unwrap();
    let node_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let node = phone(node_dir.path(), &cancel).await;
    let laptop_hint = LinkHints::new(Arc::clone(&laptop.links)).hint().unwrap();

    let key = match pair(
        &laptop,
        &node,
        Role::Node,
        "relay",
        laptop_hint.clone(),
        ndn_cert::Decision::Approve,
        &cancel,
    )
    .await
    {
        Ok(Joined::Enrolled { identity, key, .. }) => {
            assert_eq!(identity, n("/home/bob/node/relay"));
            key
        }
        other => panic!("the node is not enrolled by its node code: {other:?}"),
    };

    let (relay, _relay_shutdown, _) =
        relay_of(&laptop, &node, &key, loopback(), true, &cancel).await;
    let relay_hint = LinkHints::new(Arc::clone(&relay)).hint().unwrap();
    let phone = phone(phone_dir.path(), &cancel).await;
    match pair(
        &laptop,
        &phone,
        Role::Member,
        "phone",
        relay_hint.clone(),
        ndn_cert::Decision::Approve,
        &cancel,
    )
    .await
    {
        Ok(Joined::Enrolled { identity, .. }) => assert_eq!(identity, n("/home/bob/member/phone")),
        other => panic!("the phone is not enrolled through the node: {other:?}"),
    }
    assert!(
        !phone
            .links
            .report()
            .links
            .iter()
            .any(|l| l.key == Some(KeyFingerprint(laptop_hint.key))),
        "the phone paired through the node, never linking the laptop"
    );
    let phone_key = phone
        .links
        .key_fingerprint()
        .expect("the phone links with a key");
    assert!(
        relay
            .report()
            .links
            .iter()
            .any(|l| l.key == Some(phone_key)),
        "the node carries the phone's link"
    );

    // A tablet denied once (by a code whose first contact is the laptop) holds /home/bob and is
    // no member of it. Pairing again through the relay, a new link of its, the first contact
    // shows /home/bob/node/relay, not the CA the code names: it still pairs.
    let tablet_dir = tempfile::tempdir().unwrap();
    let tablet = joiner(tablet_dir.path(), None, &cancel).await;
    let denied = pair(
        &laptop,
        &tablet,
        Role::Member,
        "tablet",
        laptop_hint.clone(),
        ndn_cert::Decision::Deny {
            reason: "not yet".into(),
        },
        &cancel,
    )
    .await;
    assert!(denied.is_err(), "the tablet is denied: {denied:?}");
    assert!(
        tablet.p.keyring().held_for(&n("/home/bob/CA")).is_some(),
        "the denied tablet holds /home/bob"
    );
    assert!(
        !tablet
            .links
            .report()
            .links
            .iter()
            .any(|l| l.key == Some(KeyFingerprint(relay_hint.key))),
        "the tablet has no link to the relay before its first contact"
    );
    match pair(
        &laptop,
        &tablet,
        Role::Member,
        "tablet",
        relay_hint,
        ndn_cert::Decision::Approve,
        &cancel,
    )
    .await
    {
        Ok(Joined::Enrolled { identity, .. }) => {
            assert_eq!(identity, n("/home/bob/member/tablet"))
        }
        other => {
            panic!("a device holding the namespace does not pair through its relay: {other:?}")
        }
    }
    cancel.cancel();
}

/// A code's first contact is only where to try. A device holding `/home/bob` that reaches a
/// party proving another device of it (here `/home/bob/node/relay`, carrying nothing to the CA)
/// links to it for the introduction alone: no route of `/home/bob` goes over it, and when the
/// join fails (no CA record answers) the link is taken down, not kept as an identified one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_contact_proving_another_device_is_taken_down_when_the_join_fails() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let laptop_dir = tempfile::tempdir().unwrap();
    let node_dir = tempfile::tempdir().unwrap();
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let node = phone(node_dir.path(), &cancel).await;
    let laptop_hint = LinkHints::new(Arc::clone(&laptop.links)).hint().unwrap();
    let key = match pair(
        &laptop,
        &node,
        Role::Node,
        "relay",
        laptop_hint,
        ndn_cert::Decision::Approve,
        &cancel,
    )
    .await
    {
        Ok(Joined::Enrolled { key, .. }) => key,
        other => panic!("the node is not enrolled: {other:?}"),
    };
    // The same device's enrolled key, linked to no one: a /home/bob device no CA is behind.
    let (stray, _stray_shutdown, _) =
        relay_of(&laptop, &node, &key, loopback(), false, &cancel).await;
    let stray_hint = LinkHints::new(Arc::clone(&stray)).hint().unwrap();
    let made = laptop
        .host
        .pairing()
        .make(
            &PairRequest {
                role: Some(Role::Member),
                device: Some("tablet".into()),
                created_by: "uid 1000 (bob)".into(),
                own: Some(stray_hint.clone()),
                ..PairRequest::default()
            },
            &SystemResolver,
        )
        .await
        .expect("a code is made");
    let host = RealPairLinks {
        hints: LinkHints::new(Arc::clone(&node.links)),
        links: Arc::clone(&node.links),
    };
    let request = JoinRequest {
        code: made.code,
        device: None,
    };
    let stray_key = KeyFingerprint(stray_hint.key);
    let joined = tokio::time::timeout(
        Duration::from_secs(120),
        join(
            &node.p,
            &node.vault,
            &host,
            &SystemResolver,
            &request,
            &|_: &PendingEnrollInfo| {},
            &cancel,
        ),
    )
    .await
    .expect("the join ends within two minutes");
    assert!(
        joined.is_err(),
        "no CA answers behind the stray: {joined:?}"
    );
    let why = format!("{:?}", joined.err());
    let linked = || {
        node.links
            .report()
            .links
            .into_iter()
            .filter(|l| l.key == Some(stray_key))
            .collect::<Vec<_>>()
    };
    // The undial closes the link; its close lands within moments.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !linked().is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let left = linked();
    assert!(
        left.is_empty(),
        "the first contact's link is taken down when the join fails ({why}): {left:?}"
    );
    cancel.cancel();
}

/// The person approves: the phone ends `Enrolled` in `/home/bob`, its certificate fetched over
/// the enrollment link its request keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_home_network_code_pairs_a_phone_over_real_links_to_enrolled() {
    match pair_and_decide(ndn_cert::Decision::Approve).await {
        Ok(Joined::Enrolled { namespace, .. }) => assert_eq!(namespace, n("/home/bob")),
        other => panic!("the phone is not enrolled: {other:?}"),
    }
}

/// After a recovery anybody may link to ask to be let in again. Strangers who take what places
/// there are for that keep nobody from pairing by a code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_who_may_ask_again_block_no_code() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let dirs = [(); 5].map(|()| tempfile::tempdir().unwrap());
    let laptop = laptop_with(dirs[0].path(), true, &cancel).await;
    let own = LinkHints::new(Arc::clone(&laptop.links)).hint().unwrap();
    let mut strangers = Vec::new();
    let mut linked = Vec::new();
    for dir in &dirs[1..4] {
        let stranger = phone(dir.path(), &cancel).await;
        let dialled = stranger.links.dial_by_key(
            KeyFingerprint(own.key),
            None,
            laptop.links.listen_endpoints(),
            Duration::from_secs(5),
            vec![n("/home/bob")],
        );
        linked.push(dialled.await.is_ok());
        strangers.push(stranger);
    }
    assert_eq!(linked, [true, true, false], "two from one address");
    let phone = phone(dirs[4].path(), &cancel).await;
    let yes = ndn_cert::Decision::Approve;
    let joined = pair(&laptop, &phone, Role::Member, "phone", own, yes, &cancel).await;
    assert!(matches!(joined, Ok(Joined::Enrolled { .. })), "{joined:?}");
    cancel.cancel();
}

/// The person denies: the phone ends `request-denied` with the person's reason, the status
/// answer validated by the CA's certificate its decided link still carries (ndn-link.md §8.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denied_phone_hears_its_denial_and_reason_over_real_links() {
    let reason = "not one of ours";
    match pair_and_decide(ndn_cert::Decision::Deny {
        reason: reason.into(),
    })
    .await
    {
        Err(refusal) => {
            assert!(
                refusal.is(ndn_cert::report::code::REQUEST_DENIED),
                "{refusal:?}"
            );
            assert!(
                refusal.param("error").is_some_and(|e| e.contains(reason)),
                "the person's reason reaches the phone: {refusal:?}"
            );
        }
        other => panic!("the phone is not told it was denied: {other:?}"),
    }
}

/// R42: a node whose link socket listens at `0.0.0.0:P` pairs by a node code; the CA's approval
/// record lists where it takes links — this host's address on `P` (its loopback, on any host),
/// never the wildcard — signed by the node's request key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_listening_on_a_wildcard_is_recorded_at_its_host_addresses() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let laptop_dir = tempfile::tempdir().unwrap();
    let node_dir = tempfile::tempdir().unwrap();
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let node = joiner(node_dir.path(), Some("0.0.0.0:0".parse().unwrap()), &cancel).await;
    let port = node.bound.expect("the node listens").port();
    let laptop_hint = LinkHints::new(Arc::clone(&laptop.links)).hint().unwrap();
    let key = match pair(
        &laptop,
        &node,
        Role::Node,
        "hub",
        laptop_hint,
        ndn_cert::Decision::Approve,
        &cancel,
    )
    .await
    {
        Ok(Joined::Enrolled { key, .. }) => key,
        other => panic!("the node is not enrolled by its node code: {other:?}"),
    };
    let records = laptop.host.approvals().expect("approvals").records();
    let record = records
        .iter()
        .find(|r| r.key_name == key.to_string())
        .expect("the node's request is on record");
    let host: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    assert!(
        record.endpoints.contains(&host),
        "the record lists {host}: {:?}",
        record.endpoints
    );
    assert!(
        record
            .endpoints
            .iter()
            .all(|e| !e.ip().is_unspecified() && e.port() == port),
        "no wildcard, every endpoint on the bound port: {:?}",
        record.endpoints
    );
    cancel.cancel();
}

/// R42 review M2: what a linked peer reports seeing this node at never removes one of its own
/// endpoints: a node bound to `0.0.0.0:P`, fully linked to the laptop over loopback (which sees
/// it at `127.0.0.1:P`, its own host address too), still lists `127.0.0.1:P`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_observed_address_never_removes_an_endpoint() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let laptop_dir = tempfile::tempdir().unwrap();
    let node_dir = tempfile::tempdir().unwrap();
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let node = phone(node_dir.path(), &cancel).await;
    let laptop_hint = LinkHints::new(Arc::clone(&laptop.links)).hint().unwrap();
    let key = match pair(
        &laptop,
        &node,
        Role::Node,
        "hub",
        laptop_hint,
        ndn_cert::Decision::Approve,
        &cancel,
    )
    .await
    {
        Ok(Joined::Enrolled { key, .. }) => key,
        other => panic!("the node is not enrolled by its node code: {other:?}"),
    };
    let (hub, _shutdown, bound) = relay_of(
        &laptop,
        &node,
        &key,
        "0.0.0.0:0".parse().unwrap(),
        true,
        &cancel,
    )
    .await;
    let own: SocketAddr = format!("127.0.0.1:{}", bound.port()).parse().unwrap();
    // Until the laptop tells the hub where it sees it.
    let observed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if hub
                .hint_candidates()
                .iter()
                .any(|c| c.kind == ndn_link::CandidateKind::Reflexive && c.addr == own)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        observed.is_ok(),
        "the laptop reports seeing the hub at {own}"
    );
    assert!(
        hub.listen_endpoints().contains(&own),
        "{own} stays an endpoint: {:?}",
        hub.listen_endpoints()
    );
    cancel.cancel();
}

/// R53 gap 3: a member device on a first-contact node, holding its encryption keys before it
/// pairs (as ndn-agent's pairing does), pairs over real links with the laptop running its
/// encryption duties: the moment `join` returns, with no wait, the PIB it pairs into holds the
/// namespace's current person key (the grant SUCCESS carried, applied before `join` returns).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_paired_over_real_links_holds_the_person_key_when_join_returns() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let laptop_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    // The laptop as the running root device: its encryption duties and own certificates served.
    let tasks = tokio_util::task::TaskTracker::new();
    let engine = laptop.p.engine().clone();
    let store = PibContextStore::new(laptop_dir.path());
    let (face, publisher) = ndn_namespace::publish::prepare(&store, engine.faces().alloc_id());
    engine.add_face(face, cancel.child_token());
    let published = publisher.spawn(&engine, cancel.child_token(), &tasks);
    let pib = FilePib::open(laptop_dir.path(), None).unwrap();
    let own: Vec<Bytes> = pib
        .list_keys()
        .unwrap()
        .iter()
        .filter_map(|k| pib.get_issued_cert(k).ok().flatten())
        .collect();
    let keyring = engine.security().unwrap().keyring().clone();
    let _ = ndn_cert::load_persisted_contexts(laptop_dir.path(), &keyring);
    let _own = ndn_namespace::publish::OwnCertificates::spawn(
        &engine,
        own,
        &[],
        &keyring,
        cancel.child_token(),
        &tasks,
    );
    let enc = laptop.host.run_enc(published);
    enc.started().await;
    let (ctx, _) = ndn_cert::read_stored_context(laptop_dir.path(), &n("/home/bob"))
        .unwrap()
        .expect("the namespace is kept");
    let current = ctx
        .keys_with_role(ndn_security::KeyRole::PERSON_ENCRYPTION)
        .next()
        .expect("the namespace lists a person key")
        .clone();

    // As ndn-agent's first-contact node: its engine validates by the default profile, and it
    // holds its encryption keys (an empty PIB's) before it pairs.
    let phone = joiner_with(phone_dir.path(), None, SecurityProfile::Default, &cancel).await;
    let keys = || ndn_security::EncKeys::open(Arc::new(phone.vault.pib().unwrap()));
    phone
        .p
        .hold_enc_keys(keys(), &phone.vault)
        .await
        .expect("encryption keys held");
    let own = LinkHints::new(Arc::clone(&laptop.links))
        .hint()
        .expect("the laptop listens: it has a link hint");
    let joined = pair(
        &laptop,
        &phone,
        Role::Member,
        "phone",
        own,
        ndn_cert::Decision::Approve,
        &cancel,
    )
    .await;
    // No wait: what the PIB holds the moment the join returns.
    let held: Vec<Name> = keys().held().unwrap().into_iter().map(|(k, _)| k).collect();
    let Ok(Joined::Enrolled { .. }) = joined else {
        panic!("the phone is not enrolled: {joined:?}");
    };
    assert!(
        held.contains(&current),
        "the paired member holds {current} when the join returns; it holds {held:?}"
    );
    drop(enc);
    cancel.cancel();
}

/// What a server's links are to its join, as a daemon's: the link it was offered the code over.
/// With `false` the server never says that it has its certificate.
struct ServerLinks<'a>(&'a Arc<Links>, &'a ndn_link::HubDialled, bool);

impl ndn_namespace::pair::join::HubLinks for ServerLinks<'_> {
    fn link_fingerprint(&self) -> Option<[u8; 32]> {
        self.0.key_fingerprint().map(|key| key.0)
    }

    fn enrolled(&self) {
        if self.2 {
            self.0.identities_changed();
            self.1.enrolled();
        }
    }

    fn ended<'a>(&'a self) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {
            self.1.link.closed().await;
        })
    }
}

type Refused = ndn_cert::report::TrustRefusal;

/// The server's side of becoming a Hub, from its code on.
async fn waits_as_hub(
    server: &Phone,
    mut waits: ndn_link::HubWait,
    cancel: &CancellationToken,
) -> Option<Result<Joined, Refused>> {
    let dialled = waits.dialled().await?;
    Some(joins(server, &dialled, true, cancel).await)
}

async fn joins(
    server: &Phone,
    dialled: &ndn_link::HubDialled,
    says_so: bool,
    cancel: &CancellationToken,
) -> Result<Joined, Refused> {
    let hint = ndn_pair_code::hint_prefix(&dialled.namespace.clone().append("CA"));
    server.p.engine().transit().add(&hint, || {});
    let links = ServerLinks(&server.links, dialled, says_so);
    let code = std::str::from_utf8(&dialled.offer).unwrap();
    let key = dialled.key.0;
    ndn_namespace::pair::join::join_offered(
        &server.p,
        &server.vault,
        &links,
        &dialled.namespace,
        code,
        key,
        cancel,
    )
    .await
}

/// The laptop's side: the person pasted the server's code and said yes. `meant` is the link key
/// the offer is for.
async fn makes_a_hub(
    laptop: &Laptop,
    device: &str,
    (key, addr): (KeyFingerprint, SocketAddr),
    secret: ndn_pair_code::HubSecret,
    meant: KeyFingerprint,
) -> Result<ndn_cert::approval::ApprovalRecord, String> {
    makes_a_hub_within(laptop, device, (key, addr), secret, meant, None).await
}

/// [`makes_a_hub`], by an offer that is over after `within` seconds.
async fn makes_a_hub_within(
    laptop: &Laptop,
    device: &str,
    (key, addr): (KeyFingerprint, SocketAddr),
    secret: ndn_pair_code::HubSecret,
    meant: KeyFingerprint,
    within: Option<u64>,
) -> Result<ndn_cert::approval::ApprovalRecord, String> {
    let own = laptop.links.key_fingerprint().unwrap();
    let pairing = laptop.host.pairing();
    let offer = pairing.offer(device, meant.0, own.0, "bob").await;
    let mut offer = offer.map_err(|e| format!("{e:?}"))?;
    if let Some(within) = within {
        offer.until = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + within;
    }
    let dial = ndn_link::HubDial {
        key,
        secret,
        addrs: vec![addr],
        namespace: n("/home/bob"),
        offer: Bytes::from(offer.code.clone()),
    };
    let link = laptop
        .links
        .dial_hub(dial, Duration::from_secs(10), |_| ())
        .await;
    let link = link.map_err(|e| format!("{e:?}"))?;
    let let_in = pairing.let_in(&offer, "bob", link.ended()).await;
    let_in.map_err(|e| format!("{e:?}"))
}

fn hub_secret() -> ndn_pair_code::HubSecret {
    let mut secret = [0; 16];
    getrandom::getrandom(&mut secret).unwrap();
    ndn_pair_code::HubSecret::new(secret)
}

/// hs1: a server that waits by its code is dialled by the laptop, which can't be reached from
/// there, and both prove the code. The server asks to be let in over that very link and is,
/// though nobody confirms six digits: the person said yes before it was dialled. The code it was
/// offered is used then, and the server is a node of the namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_becomes_a_hub_by_its_code() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let (laptop_dir, server_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let server = joiner(server_dir.path(), Some(loopback()), &cancel).await;
    let (key, secret) = (server.links.key_fingerprint().unwrap(), hub_secret());
    let waits = server.links.wait_as_hub(secret.clone(), WITHIN);
    let at = (key, server.bound.unwrap());
    let both = async {
        tokio::join!(
            waits_as_hub(&server, waits, &cancel),
            makes_a_hub(&laptop, "hub", at, secret, key)
        )
    };
    let (joined, let_in) = tokio::time::timeout(WITHIN, both).await.expect("in time");
    match joined {
        Some(Ok(Joined::Enrolled { identity, .. })) => {
            assert_eq!(identity, n("/home/bob/node/hub"));
        }
        other => panic!("the server is no node: {other:?}"),
    }
    assert!(let_in.unwrap().endpoints.is_empty(), "it says no addresses");
    assert!(!laptop.host.pairing().code_open_for(&n("/home/bob")));
    cancel.cancel();
}

const WITHIN: Duration = Duration::from_secs(60);

/// hs11: whoever else asks by what the server was offered, by another link key, is denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_lets_in_the_server_it_was_made_for_alone() {
    let cancel = CancellationToken::new();
    common::log_to_file();
    let (laptop_dir, server_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let server = joiner(server_dir.path(), Some(loopback()), &cancel).await;
    let (key, secret) = (server.links.key_fingerprint().unwrap(), hub_secret());
    let waits = server.links.wait_as_hub(secret.clone(), WITHIN);
    let at = (key, server.bound.unwrap());
    let both = async {
        tokio::join!(
            waits_as_hub(&server, waits, &cancel),
            makes_a_hub(&laptop, "hub", at, secret, KeyFingerprint([0x77; 32]))
        )
    };
    let (joined, let_in) = tokio::time::timeout(WITHIN, both).await.expect("in time");
    assert!(let_in.is_err(), "{let_in:?}");
    assert!(matches!(joined, Some(Err(_))), "{joined:?}");
    cancel.cancel();
}

/// The laptop made `role`'s code of `/home/bob` and sends it over a link it says is for
/// `namespace`: what the server's join says, and whether it holds the context then.
async fn offered(role: Role, namespace: &str) -> (Refused, bool) {
    let cancel = CancellationToken::new();
    let (laptop_dir, server_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(laptop_dir.path(), &cancel).await;
    let server = joiner(server_dir.path(), Some(loopback()), &cancel).await;
    let own = LinkHints::new(Arc::clone(&laptop.links)).hint();
    let request = PairRequest {
        role: Some(role),
        device: Some("hub".into()),
        own,
        ..PairRequest::default()
    };
    let made = laptop
        .host
        .pairing()
        .make(&request, &SystemResolver)
        .await
        .unwrap();
    let secret = hub_secret();
    let waits = server.links.wait_as_hub(secret.clone(), WITHIN);
    let dial = ndn_link::HubDial {
        key: server.links.key_fingerprint().unwrap(),
        secret,
        addrs: vec![server.bound.unwrap()],
        namespace: n(namespace),
        offer: Bytes::from(made.code.clone()),
    };
    let dials = async {
        let link = laptop.links.dial_hub(dial, WITHIN, |_| ()).await.unwrap();
        // It ends with the server's join, though nobody here closes it.
        assert!(!link.ended().await);
    };
    let both = async { tokio::join!(waits_as_hub(&server, waits, &cancel), dials) };
    let (joined, ()) = tokio::time::timeout(WITHIN, both)
        .await
        .expect("the link ends");
    let held = !server
        .p
        .keyring()
        .contexts()
        .iter()
        .all(|c| c.namespace().is_empty());
    let left = async {
        while !server.links.report().links.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let gone = tokio::time::timeout(Duration::from_secs(5), left).await;
    gone.expect("no link is left");
    cancel.cancel();
    (joined.unwrap().unwrap_err(), held)
}

/// A server is let in as a node alone, by an offer of the namespace its link is for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_takes_no_offer_for_another_role_or_namespace() {
    use ndn_cert::report::code;
    let (member, held) = offered(Role::Member, "/home/bob").await;
    assert!(member.is(code::INVITE_FOR_ANOTHER_ROLE), "{member:?}");
    assert!(!held, "nothing is adopted");
    let (other, held) = offered(Role::Node, "/home/ann").await;
    assert!(other.is(code::PAIR_CODE_UNREADABLE), "{other:?}");
    assert!(!held, "nothing is adopted");
}

/// The key in the code is one that a recovery ended: nothing is dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_with_an_ended_key_isn_t_dialled() {
    let cancel = CancellationToken::new();
    let dir = tempfile::tempdir().unwrap();
    let server = joiner(dir.path(), Some(loopback()), &cancel).await;
    let (engine, _shutdown, _) = engine().await;
    let keys = SecurityManager::new();
    let ended = keys
        .generate_ed25519(n("/home/bob/node/hub/KEY/1"))
        .unwrap();
    let signer = keys.get_signer_sync(&ended).unwrap();
    let certificate = Certificate {
        name: Arc::new(ended.clone().append("CA").append("1")),
        public_key: signer.public_key().unwrap(),
        valid_from: 0,
        valid_until: u64::MAX,
        issuer: None,
        signed_region: None,
        sig_value: None,
        sig_type: ndn_packet::SignatureType::SignatureEd25519,
    };
    let context = ndn_security::SignedTrustContext::hierarchical(n("/home/bob"))
        .with_version(2)
        .with_revocation(ended);
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(context)).unwrap();
    let trust = Trust {
        keyring,
        chain: Vec::new(),
        ca_keys: Vec::new(),
        known: Some(certificate),
    };
    let own = keys.generate_ed25519(n("/desk/KEY/1")).unwrap();
    let own = LinkKey::from_signer(keys.get_signer_sync(&own).unwrap()).unwrap();
    let (desk, _) = links(&engine, Arc::new(own), trust, None, &cancel);
    let secret = hub_secret();
    let mut waits = server
        .links
        .wait_as_hub(secret.clone(), Duration::from_secs(2));
    let dial = ndn_link::HubDial {
        key: server.links.key_fingerprint().unwrap(),
        secret,
        addrs: vec![server.bound.unwrap()],
        namespace: n("/home/bob"),
        offer: Bytes::from_static(b"a code"),
    };
    let refused = desk.dial_hub(dial, WITHIN, |_| ()).await.err().unwrap();
    assert_eq!(refused.code, "key-revoked", "{refused:?}");
    assert!(waits.dialled().await.is_none(), "it wasn't dialled");
    cancel.cancel();
}

/// A server that says it has its certificate and never asked for one isn't taken for the Hub
/// that has the name already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_never_asked_doesn_t_pass_for_an_older_hub() {
    let cancel = CancellationToken::new();
    let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let laptop = laptop(dirs[0].path(), &cancel).await;
    for (dir, asks) in [(&dirs[1], true), (&dirs[2], false)] {
        let server = joiner(dir.path(), Some(loopback()), &cancel).await;
        let (key, secret) = (server.links.key_fingerprint().unwrap(), hub_secret());
        let mut waits = server.links.wait_as_hub(secret.clone(), WITHIN);
        let its_side = async {
            match asks {
                true => {
                    let joined = waits_as_hub(&server, waits, &cancel).await;
                    assert!(matches!(joined, Some(Ok(_))), "{joined:?}");
                }
                false => waits.dialled().await.unwrap().enrolled(),
            }
        };
        let at = (key, server.bound.unwrap());
        let both = async { tokio::join!(its_side, makes_a_hub(&laptop, "hub", at, secret, key)) };
        let ((), let_in) = tokio::time::timeout(WITHIN, both).await.expect("in time");
        assert_eq!(let_in.is_ok(), asks, "{let_in:?}");
    }
    cancel.cancel();
}

/// A server that holds the link open and never asks, or is let in and never says that it has its
/// certificate, isn't waited for beyond the offer's end and a little.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_goes_no_further_isn_t_waited_for_without_end() {
    let cancel = CancellationToken::new();
    let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let laptop = laptop(dirs[0].path(), &cancel).await;
    for (dir, asks) in [(&dirs[1], false), (&dirs[2], true)] {
        let server = joiner(dir.path(), Some(loopback()), &cancel).await;
        let (key, secret) = (server.links.key_fingerprint().unwrap(), hub_secret());
        let mut waits = server.links.wait_as_hub(secret.clone(), WITHIN);
        let its_side = async {
            let dialled = waits.dialled().await.unwrap();
            if asks {
                let joined = joins(&server, &dialled, false, &cancel).await;
                assert!(joined.is_ok(), "{joined:?}");
            }
            dialled
        };
        let device = format!("hub-{asks}");
        let at = (key, server.bound.unwrap());
        let makes = makes_a_hub_within(&laptop, &device, at, secret, key, Some(5));
        let both = async { tokio::join!(its_side, makes) };
        let ended = tokio::time::timeout(Duration::from_secs(30), both).await;
        let (_dialled, let_in) = ended.expect("the wait ends");
        assert!(let_in.is_err(), "{let_in:?}");
    }
    cancel.cancel();
}

/// How far a server has come to be a Hub, as either side's disk or links show it.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// The server waits, and is dialled.
    Dialled,
    /// It holds the person's trust context.
    Adopted,
    /// The CA has its request.
    Asked,
    /// The request is approved.
    Approved,
    /// Its certificate is made.
    Issued,
    /// It has its certificate.
    Stored,
}

impl Step {
    const ALL: [Step; 6] = [
        Step::Dialled,
        Step::Adopted,
        Step::Asked,
        Step::Approved,
        Step::Issued,
        Step::Stored,
    ];

    fn reached(self, laptop: &Laptop, server: &Phone, identity: &Name) -> bool {
        use ndn_cert::approval::ApprovalState::Approved;
        let records = laptop.host.approvals().unwrap().records();
        let of_it = |r: &&ndn_cert::approval::ApprovalRecord| {
            r.key_name.starts_with(&format!("{identity}/"))
        };
        let state = records.iter().find(of_it).map(|r| &r.state);
        match self {
            Step::Dialled => !server.links.report().links.is_empty(),
            Step::Adopted => server.p.held_context(&n("/home/bob")).is_some(),
            Step::Asked => state.is_some(),
            Step::Approved => matches!(state, Some(Approved { .. })),
            Step::Issued => matches!(
                state,
                Some(Approved {
                    issued: Some(_),
                    ..
                })
            ),
            Step::Stored => is_node(server, identity),
        }
    }
}

/// Whether the server keeps a certificate as `identity`: it is that person's Hub.
fn is_node(server: &Phone, identity: &Name) -> bool {
    let keys = server.vault.keys().unwrap();
    let mut keys = keys.iter().filter(|key| key.has_prefix(identity));
    keys.any(|key| matches!(server.vault.issued_certificate(key), Ok(Some(_))))
}

/// A server's host started, over what `dir` keeps.
async fn start_server(dir: &Path, cancel: &CancellationToken) -> Phone {
    let server = joiner(dir, Some(loopback()), cancel).await;
    let store = PibContextStore::new(&server.vault.root);
    let stored = ndn_namespace::ContextStore::stored_contexts(&store);
    for stored in stored.unwrap_or_default() {
        server
            .p
            .keyring()
            .adopt(Arc::new(stored.read.unwrap().0))
            .unwrap();
    }
    server
}

/// hs7: either side is killed as each step is reached, and starts again from its disk. The other
/// notices by itself. The server is then the person's Hub, or becomes it by a new code: nothing
/// that was left behind is in the way.
async fn killed_at_every_step(laptop_dies: bool) {
    let all = CancellationToken::new();
    common::log_to_file();
    let laptop_dir = tempfile::tempdir().unwrap();
    let mut of_laptop = all.child_token();
    let mut laptop = laptop(laptop_dir.path(), &of_laptop).await;
    for step in Step::ALL {
        eprintln!("killed when {step:?}, the laptop: {laptop_dies}");
        let device = format!("hub-{step:?}").to_lowercase();
        let identity = n("/home/bob/node").append(&device);
        let server_dir = tempfile::tempdir().unwrap();
        let mut of_server = all.child_token();
        let mut server = start_server(server_dir.path(), &of_server).await;
        let (key, secret) = (server.links.key_fingerprint().unwrap(), hub_secret());
        let waits = server.links.wait_as_hub(secret.clone(), WITHIN);
        let at = (key, server.bound.unwrap());
        {
            let reached = async {
                while !step.reached(&laptop, &server, &identity) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            // Box both sides so debug builds do not inline four copies of the join/approve
            // futures onto the 2 MiB test-thread stack.
            let joins = Box::pin(waits_as_hub(&server, waits, &of_server));
            let lets_in = Box::pin(makes_a_hub(&laptop, &device, at, secret, key));
            let run = async {
                // The one killed goes no further; the other comes to its end.
                if laptop_dies {
                    let dies = async {
                        tokio::select! { _ = lets_in => (), () = reached => () }
                        of_laptop.cancel();
                    };
                    let (joined, ()) = tokio::join!(joins, dies);
                    eprintln!("the server says {joined:?}");
                } else {
                    let dies = async {
                        tokio::select! { _ = joins => (), () = reached => () }
                        of_server.cancel();
                    };
                    let (let_in, ()) = tokio::join!(lets_in, dies);
                    eprintln!("the laptop says {let_in:?}");
                }
            };
            let ended = tokio::time::timeout(WITHIN, run).await;
            ended.unwrap_or_else(|_| panic!("{step:?}: the other never noticed"));
        }
        if laptop_dies {
            of_laptop = all.child_token();
            laptop = start_laptop(laptop_dir.path(), laptop.kept.clone(), &of_laptop).await;
        } else {
            of_server = all.child_token();
            server = start_server(server_dir.path(), &of_server).await;
        }
        if is_node(&server, &identity) {
            continue;
        }
        let (key, secret) = (server.links.key_fingerprint().unwrap(), hub_secret());
        let waits = server.links.wait_as_hub(secret.clone(), WITHIN);
        let at = (key, server.bound.unwrap());
        let both = async {
            tokio::join!(
                Box::pin(waits_as_hub(&server, waits, &of_server)),
                Box::pin(makes_a_hub(&laptop, &device, at, secret, key))
            )
        };
        let (joined, let_in) = tokio::time::timeout(WITHIN, both).await.expect("in time");
        assert!(
            matches!(joined, Some(Ok(Joined::Enrolled { .. }))),
            "{step:?}: {joined:?}"
        );
        assert!(let_in.is_ok(), "{step:?}: {let_in:?}");
        assert!(is_node(&server, &identity));
    }
    all.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_killed_at_every_step_becomes_a_hub_all_the_same() {
    killed_at_every_step(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_laptop_killed_at_every_step_makes_the_server_a_hub_all_the_same() {
    killed_at_every_step(true).await;
}
