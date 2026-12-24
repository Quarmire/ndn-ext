//! [`Links::shutdown`] on real forwarder engines (ndn-link.md §6.4): once it
//! returns, no face or route of a link is left in the engine that keeps
//! running, a link that was coming up included; it leaves the host's token
//! alone; it leaves no socket of the links bound; and it is refused, saying
//! why, from a task of the links.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_quic::{LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_security::{Certificate, Ed25519Signer, Keyring, SecurityProfile};
use ndn_transport::{Face, FaceId, FaceKind};
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::*;
use crate::{
    ConfiguredEndpoints, EngineFaces, FaceSink, LinkSetup, LinkTrust, RelayService, Route,
};

fn key(seed: u8) -> LinkKey {
    LinkKey::from_signer(Arc::new(Ed25519Signer::from_seed(
        &[seed; 32],
        format!("/ns/member/d{seed}/KEY/k").parse().unwrap(),
    )))
    .unwrap()
}

/// No namespace held, no certificate: links only by expected keys.
struct NoTrust(Arc<Keyring>);

impl LinkTrust for NoTrust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.0
    }
    fn own_chain(&self) -> Vec<Bytes> {
        Vec::new()
    }
    fn known_certificate(&self, _: &Name) -> Option<Certificate> {
        None
    }
    fn known_certificate_of_key(&self, _: &KeyFingerprint) -> Option<Certificate> {
        None
    }
}

/// The engine's own [`EngineFaces`], remembering the link faces it was
/// given. While `hold` is set, the first link face's routes are added only
/// once the face's token is cancelled: a link still coming up when the
/// links stop (`holding` is told when it waits).
struct Held {
    engine: EngineFaces,
    link_faces: Mutex<Vec<FaceId>>,
    tokens: Mutex<HashMap<FaceId, CancellationToken>>,
    hold: AtomicBool,
    holding: Notify,
}

impl Held {
    fn new(engine: ForwarderEngine, hold: bool) -> Arc<Held> {
        Arc::new(Held {
            engine: EngineFaces(engine),
            link_faces: Mutex::new(Vec::new()),
            tokens: Mutex::new(HashMap::new()),
            hold: AtomicBool::new(hold),
            holding: Notify::new(),
        })
    }

    /// The link faces the engine still has, or still routes to.
    fn left(&self) -> Vec<FaceId> {
        let engine = &self.engine.0;
        self.link_faces
            .lock()
            .iter()
            .copied()
            .filter(|f| engine.faces().get(*f).is_some() || engine.fib().routes_to(*f))
            .collect()
    }
}

impl FaceSink for Held {
    fn alloc_face_id(&self) -> FaceId {
        self.engine.alloc_face_id()
    }
    fn add_face(&self, face: Face, cancel: CancellationToken) {
        if face.kind() == FaceKind::Quic {
            self.link_faces.lock().push(face.id());
            self.tokens.lock().insert(face.id(), cancel.clone());
        }
        self.engine.add_face(face, cancel);
    }
    fn remove_face(&self, face: FaceId) {
        self.engine.remove_face(face);
    }
    fn add_routes(&self, face: FaceId, routes: &[Route]) {
        let token = self.tokens.lock().get(&face).cloned();
        if let Some(token) = token
            && self.hold.swap(false, Ordering::SeqCst)
        {
            self.holding.notify_one();
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        self.engine.add_routes(face, routes);
    }
    fn remove_routes(&self, face: FaceId, prefixes: &[Name]) {
        self.engine.remove_routes(face, prefixes);
    }
    fn routes_to(&self, face: FaceId) -> bool {
        self.engine.routes_to(face)
    }
    fn transit(&self, namespace: &Name, served: bool) {
        self.engine.transit(namespace, served);
    }
}

struct Device {
    links: Arc<Links>,
    sink: Arc<Held>,
    addr: Option<String>,
    _engine: ShutdownHandle,
}

async fn device(
    key: LinkKey,
    peers: Vec<PeerSpec>,
    listen: bool,
    hold: bool,
    cancel: &CancellationToken,
) -> Device {
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(SecurityProfile::Disabled)
        .build()
        .await
        .unwrap();
    let key: Arc<dyn LinkKeySource> = Arc::new(key);
    let transport = LinkTransportConfig::default();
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
    let sink = Held::new(engine, hold);
    let links = Links::start(
        LinkSetup {
            peers,
            key,
            trust: Arc::new(NoTrust(Arc::new(Keyring::new()))),
            faces: Arc::clone(&sink) as Arc<dyn FaceSink>,
            paths: Arc::new(ConfiguredEndpoints),
            candidates: Vec::new(),
            socket,
            transport,
            relays: Default::default(),
            service: RelayService::default(),
            direct: Default::default(),
            reliability: Default::default(),
        },
        cancel.clone(),
        &TaskTracker::new(),
    );
    Device {
        links,
        sink,
        addr,
        _engine: shutdown,
    }
}

fn peer(key: KeyFingerprint, endpoint: Option<String>, routes: Option<Vec<Name>>) -> PeerSpec {
    PeerSpec {
        label: key.to_string(),
        key: Some(key),
        endpoints: endpoint.into_iter().collect(),
        routes,
        persistent: false,
        ..PeerSpec::default()
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what}: not within 10 s");
}

/// A dialler of the listener, holding its first link's routes while `hold`.
async fn pair(seeds: (u8, u8), hold: bool, cancel: &CancellationToken) -> (Device, Device) {
    let (a, b) = (key(seeds.0), key(seeds.1));
    let (fa, fb) = (a.fingerprint(), b.fingerprint());
    let listener = device(b, vec![peer(fa, None, None)], true, false, cancel).await;
    let routes = Some(vec!["/b".parse().unwrap()]);
    let dialer = device(
        a,
        vec![peer(fb, listener.addr.clone(), routes)],
        false,
        hold,
        cancel,
    )
    .await;
    (dialer, listener)
}

/// A host that stops its links and starts them again listens where it did:
/// the address is free when `shutdown` returns, with the links still held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_shutdown_the_links_address_can_be_bound_at_once_while_the_links_are_held() {
    let cancel = CancellationToken::new();
    let (dialer, listener) = pair((47, 48), false, &cancel).await;
    until("the link is up", || {
        !dialer.sink.link_faces.lock().is_empty() && !listener.sink.link_faces.lock().is_empty()
    })
    .await;
    let dial_only: Vec<_> = dialer.links.dialers.lock().values().cloned().collect();
    let dialled_from = dial_only[0].local_addr().unwrap();

    listener.links.shutdown().await.unwrap();
    let addr = listener.addr.as_ref().unwrap();
    std::net::UdpSocket::bind(addr).expect("the listener's address is free");

    dialer.links.shutdown().await.unwrap();
    std::net::UdpSocket::bind(dialled_from).expect("the dial-only socket is closed too");
    assert!(
        dialer.links.endpoint_for(addr.parse().unwrap()).is_err(),
        "links that were shut down open no socket"
    );
}

/// Links that are shutting down dial nothing more, from the moment they tell
/// their peers: a socket opened after that would link a device that is never
/// told of the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_that_are_shutting_down_open_no_dial_socket() {
    let cancel = CancellationToken::new();
    let (_dialer, listener) = pair((49, 50), false, &cancel).await;
    until("the link is up", || {
        !listener.sink.link_faces.lock().is_empty()
    })
    .await;
    let mut shutdown = std::pin::pin!(listener.links.shutdown());
    assert!(
        futures::poll!(shutdown.as_mut()).is_pending(),
        "it waits for the peer to be told"
    );
    // The host's socket is IPv4: this family needs a dial-only one.
    let refused = listener
        .links
        .endpoint_for("[::1]:6367".parse().unwrap())
        .err()
        .expect("a dial socket was opened during the shutdown");
    assert!(refused.to_string().contains("shut"), "{refused}");
    shutdown.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_shutdown_no_face_or_route_of_an_up_link_is_left_in_the_running_engine() {
    let cancel = CancellationToken::new();
    let (dialer, _listener) = pair((41, 42), false, &cancel).await;
    until("the link is up and routed", || {
        dialer
            .sink
            .link_faces
            .lock()
            .iter()
            .any(|f| dialer.sink.engine.0.fib().routes_to(*f))
    })
    .await;
    dialer.links.shutdown().await.unwrap();
    assert_eq!(
        dialer.sink.left(),
        Vec::<FaceId>::new(),
        "a link face or route outlived the shutdown"
    );
    cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_shutdown_no_face_or_route_of_a_link_coming_up_is_left_in_the_running_engine() {
    let cancel = CancellationToken::new();
    let (dialer, _listener) = pair((43, 44), true, &cancel).await;
    tokio::time::timeout(Duration::from_secs(10), dialer.sink.holding.notified())
        .await
        .expect("the link came up to its routes");
    dialer.links.shutdown().await.unwrap();
    assert_eq!(
        dialer.sink.left(),
        Vec::<FaceId>::new(),
        "the face or routes of the link coming up outlived the shutdown"
    );
    cancel.cancel();
}

#[tokio::test]
async fn shutdown_leaves_the_hosts_token_alone() {
    let host = CancellationToken::new();
    let alone = device(key(45), Vec::new(), false, false, &host).await;
    alone.links.shutdown().await.unwrap();
    assert!(
        !host.is_cancelled(),
        "the links' shutdown cancelled the token of the host that started them"
    );
}

#[tokio::test]
async fn shutdown_from_a_task_of_the_links_is_refused_saying_why() {
    let cancel = CancellationToken::new();
    let alone = device(key(46), Vec::new(), false, false, &cancel).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let links = Arc::clone(&alone.links);
    alone.links.spawn(async move {
        let _ = tx.send(links.shutdown().await.map_err(|e| e.to_string()));
    });
    let why = rx
        .await
        .expect("the task ran")
        .expect_err("a task of the links shut them down");
    assert!(why.contains("task of these links"), "{why}");
    alone.links.shutdown().await.unwrap();
    cancel.cancel();
}
