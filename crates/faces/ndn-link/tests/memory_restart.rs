//! Link memory with no data layer (R39): two devices of one person, each on a
//! forwarder of its own, and the memory kept in a file store
//! (`ndn_sync::store::BackendStore` over fjall) through [`DeviceMemory`]. Device
//! A lists no peer entry for B; B dials A, A admits B by its identity in the
//! held namespace and remembers it. After A restarts over the same store, with
//! no peer entry, A links to B from its memory alone, at the address it kept
//! (m1). With `persist_addresses` off, A's record after the restart has no
//! address and A makes no link to B (m2): the link of m1 is memory's doing.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ShutdownHandle};
use ndn_face_quic::{KeyFingerprint, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_link::{
    ConfiguredEndpoints, DeviceMemory, EngineFaces, HostCandidates, LinkSetup, LinkTrust, Links,
    MemoryOptions, PathKind, PeerRecord, PeerSpec,
};
use ndn_packet::Name;
use ndn_security::self_certifying::Genesis;
use ndn_security::{Certificate, Keyring, SecurityManager, SecurityProfile, SignedTrustContext};
use ndn_sync::store::BackendStore;
use tokio_util::sync::CancellationToken;

const VALIDITY_MS: u64 = 365 * 24 * 3600 * 1000;
const LONG: Duration = Duration::from_secs(30);

/// The person's root is a plain file (`RootStoreChoice::File`): no secret is
/// ever asked.
struct NoSecrets;

#[async_trait::async_trait]
impl ndn_namespace::root::SecretSource for NoSecrets {
    async fn secret(
        &self,
        request: &ndn_namespace::root::SecretRequest,
    ) -> Result<ndn_cert::RootSecret, ndn_namespace::root::RootError> {
        Err(ndn_namespace::root::RootError::new(
            ndn_namespace::code::SECRET_UNAVAILABLE,
            format!(
                "the test's root is a plain file and asks no {}",
                request.kind.as_str()
            ),
        ))
    }
}

/// Alice: a self-certifying namespace made by `ndn_namespace::root::init` in a
/// PIB of her own, whose CA certifies each device.
struct Person {
    ns: Name,
    authority: SecurityManager,
    issuer: Name,
    ctx: Arc<SignedTrustContext>,
    genesis: Genesis,
    chain: Vec<Certificate>,
    _pib: tempfile::TempDir,
}

impl Person {
    async fn alice() -> Person {
        let pib = tempfile::tempdir().unwrap();
        let made = ndn_namespace::root::init::init(
            ndn_namespace::root::init::InitRequest {
                pib_dir: pib.path().to_path_buf(),
                namespace: ndn_namespace::root::init::InitNamespace::SelfCertifying {
                    key: ndn_cert::GenesisKey::from_seed([0xA1; 32]).offline(),
                    given: None,
                },
                device: "root".into(),
                force: false,
                stated: ndn_cert::PolicyInput::default(),
                root: ndn_namespace::root::init::RootStoreChoice::File,
                keeper: None,
                key_store: Some(ndn_security::KeyStore::File),
            },
            &NoSecrets,
        )
        .await
        .unwrap();
        assert!(made.self_certifying);
        let made = made.persisted;
        let ns = made.init.context.namespace().clone();
        let authority = SecurityManager::from_pib(
            &ndn_security::FilePib::open(pib.path(), None).unwrap(),
            &ns.clone().append("CA"),
        )
        .unwrap();
        Person {
            ns,
            authority,
            issuer: made.ca_key,
            ctx: made.init.context,
            genesis: made
                .init
                .genesis
                .expect("a self-certifying namespace has a genesis"),
            chain: vec![made.ca_cert, made.init.anchor],
            _pib: pib,
        }
    }
}

/// The host's trust data: a keyring holding alice, and the device's chain.
struct Trust {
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
    fn known_certificate_of_key(&self, _: &KeyFingerprint) -> Option<Certificate> {
        None
    }
}

/// What a device keeps across its runs: its keys and its trust.
struct Kept {
    ns: Name,
    link_key: Arc<dyn LinkKeySource>,
    fingerprint: KeyFingerprint,
    trust: Arc<Trust>,
}

impl Kept {
    async fn new(person: &Person, label: &str) -> Kept {
        let name = person.ns.clone().append("member").append(label);
        let keys = SecurityManager::new();
        let key_name = keys
            .generate_ed25519(name.clone().append("KEY").append("1"))
            .unwrap();
        let signer = keys.get_signer_sync(&key_name).unwrap();
        let public = signer.public_key().unwrap();
        let cert = person
            .authority
            .certify_as(
                &key_name,
                public,
                &person.issuer,
                VALIDITY_MS,
                ndn_security::cert_name::NDNCERT_ISSUER,
                None,
            )
            .await
            .unwrap();
        let link_key = LinkKey::from_signer(signer).unwrap();
        let fingerprint = link_key.fingerprint();
        let keyring = Arc::new(Keyring::new());
        keyring
            .adopt_genesis(&person.genesis, Arc::clone(&person.ctx))
            .unwrap();
        let chain = std::iter::once(&cert)
            .chain(&person.chain)
            .map(|c| c.data_wire().unwrap())
            .collect();
        Kept {
            ns: person.ns.clone(),
            link_key: Arc::new(link_key),
            fingerprint,
            trust: Arc::new(Trust { keyring, chain }),
        }
    }
}

/// A run of a device: a forwarder of its own and links on a loopback socket.
struct Run {
    links: Arc<Links>,
    addr: SocketAddr,
    cancel: CancellationToken,
    _shutdown: ShutdownHandle,
}

impl Run {
    async fn start(kept: &Kept, at: SocketAddr, peers: Vec<PeerSpec>) -> Run {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(SecurityProfile::Disabled)
            .build()
            .await
            .unwrap();
        ndn_namespace::sync_group::carry(&engine, &kept.ns);
        let transport = LinkTransportConfig::default();
        let socket =
            Arc::new(LinkEndpoint::bind(at, Arc::clone(&kept.link_key), &transport, true).unwrap());
        let addr = socket.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let links = Links::start(
            LinkSetup {
                peers,
                key: Arc::clone(&kept.link_key),
                trust: kept.trust.clone(),
                faces: Arc::new(EngineFaces(engine)),
                paths: Arc::new(ConfiguredEndpoints),
                candidates: vec![Arc::new(HostCandidates {
                    include_local: true,
                })],
                socket: Some(socket),
                transport,
                relays: Default::default(),
                service: Default::default(),
                direct: Default::default(),
                reliability: Default::default(),
            },
            cancel.clone(),
            &tokio_util::task::TaskTracker::new(),
        );
        Run {
            links,
            addr,
            cancel,
            _shutdown: shutdown,
        }
    }

    /// Remember linked peers in the file store at `dir`.
    fn remember(&self, dir: &Path, persist_addresses: bool) {
        let store = BackendStore::open_fjall(dir).unwrap();
        self.links.remember(
            DeviceMemory::new(Arc::new(store)),
            MemoryOptions {
                include_local: true,
                persist_addresses,
                ..MemoryOptions::default()
            },
        );
    }

    /// The remote address of each link path this run holds to `key`.
    fn link_remotes(&self, key: KeyFingerprint) -> Vec<Option<SocketAddr>> {
        self.links
            .report()
            .links
            .iter()
            .filter(|l| l.key == Some(key))
            .flat_map(|l| l.paths.iter())
            .filter(|p| p.kind == PathKind::Link)
            .map(|p| p.remote)
            .collect()
    }

    fn record(&self, key: KeyFingerprint) -> Option<PeerRecord> {
        self.links
            .report()
            .memory
            .expect("the links keep a memory")
            .peers
            .into_iter()
            .find(|p| p.record.key == key)
            .map(|p| p.record)
    }

    /// Stop: the memory is written, every task ends, the store is let go.
    async fn stop(self) {
        self.links.shutdown().await.unwrap();
        self.cancel.cancel();
    }
}

async fn until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "not within {limit:?}: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

const ANY: &str = "127.0.0.1:0";

/// The first run: B dials A by a peer entry, A (no entry for B) admits B by
/// its identity and remembers it at B's listening address. Returns the two
/// stopped devices' keys, A's store, and B's address.
async fn first_run(
    alice: &Person,
    persist_addresses: bool,
) -> (Kept, Kept, tempfile::TempDir, SocketAddr) {
    let a = Kept::new(alice, "a").await;
    let b = Kept::new(alice, "b").await;
    let dir = tempfile::tempdir().unwrap();
    let run_a = Run::start(&a, n_addr(ANY), Vec::new()).await;
    run_a.remember(dir.path(), persist_addresses);
    let to_a = PeerSpec {
        label: "a".into(),
        device: Some(alice.ns.clone().append("member").append("a")),
        endpoints: vec![run_a.addr.to_string()],
        persistent: true,
        ..Default::default()
    };
    let run_b = Run::start(&b, n_addr(ANY), vec![to_a]).await;
    let b_addr = run_b.addr;
    until("A remembers B at B's listening address", LONG, || {
        run_a
            .record(b.fingerprint)
            .is_some_and(|r| r.addresses == vec![b_addr])
    })
    .await;
    run_a.stop().await;
    run_b.stop().await;
    (a, b, dir, b_addr)
}

fn n_addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// m1: A's link to B comes up from memory alone after A restarts, at the
/// remembered address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_with_no_data_layer_links_again_from_its_file_memory_after_a_restart() {
    let alice = Person::alice().await;
    let (a, b, dir, b_addr) = first_run(&alice, true).await;
    // B keeps listening where it did, with no entry for A.
    let run_b = Run::start(&b, b_addr, Vec::new()).await;
    let run_a = Run::start(&a, n_addr(ANY), Vec::new()).await;
    run_a.remember(dir.path(), true);
    assert_eq!(
        run_a.record(b.fingerprint).map(|r| r.addresses),
        Some(vec![b_addr]),
        "A's store kept B's address"
    );
    until("A links to B at the remembered address", LONG, || {
        run_a.link_remotes(b.fingerprint).contains(&Some(b_addr))
    })
    .await;
    run_a.stop().await;
    run_b.stop().await;
}

/// m2: with `persist_addresses` off, A's record after the restart has no
/// address and A makes no link to B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_addresses_not_kept_a_restarted_device_does_not_link_from_memory() {
    let alice = Person::alice().await;
    let (a, b, dir, b_addr) = first_run(&alice, false).await;
    let run_b = Run::start(&b, b_addr, Vec::new()).await;
    let run_a = Run::start(&a, n_addr(ANY), Vec::new()).await;
    run_a.remember(dir.path(), false);
    let record = run_a
        .record(b.fingerprint)
        .expect("A's store kept B's record");
    assert!(
        record.addresses.is_empty(),
        "no address was kept: {:?}",
        record.addresses
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        run_a.link_remotes(b.fingerprint).is_empty(),
        "A made no link to B"
    );
    assert!(
        run_b.link_remotes(a.fingerprint).is_empty(),
        "B has no link to A"
    );
    run_a.stop().await;
    run_b.stop().await;
}
