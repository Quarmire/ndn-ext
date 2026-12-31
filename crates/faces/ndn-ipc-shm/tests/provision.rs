//! The forwarder's half: who is made a shared-memory face, who is refused and why, and what is left
//! of a face nobody fetches.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::local::{InProcFace, InProcHandle};
use ndn_ipc_shm::ShmFaces;
use ndn_mgmt::{FaceProvisioner, ProvisionError, ProvisionRequest};
use ndn_mgmt_wire::ControlParameters;
use ndn_transport::{FaceId, FaceKind, FaceTrust};
use tokio_util::sync::CancellationToken;

/// A forwarder with the connections 1, 2, … of so many programs.
struct Forwarder {
    engine: ForwarderEngine,
    _shutdown: ShutdownHandle,
    _programs: Vec<InProcHandle>,
}

struct Made {
    face: FaceId,
    token: ndn_face_shm::ShmToken,
}

impl Made {
    fn socket(&self) -> PathBuf {
        ndn_face_shm::control_socket_path(&self.token)
    }
}

impl Forwarder {
    async fn with(programs: u64) -> Forwarder {
        let mut builder = EngineBuilder::new(EngineConfig::default());
        let mut handles = Vec::new();
        for id in 1..=programs {
            let (face, handle) = InProcFace::new(FaceId(id), 16);
            builder = builder.face(face);
            handles.push(handle);
        }
        let (engine, _shutdown) = builder.build().await.expect("an engine");
        Forwarder {
            engine,
            _shutdown,
            _programs: handles,
        }
    }

    async fn ask_with(
        &self,
        faces: &ShmFaces,
        from: Option<u64>,
        token: Option<&[u8]>,
    ) -> Result<FaceId, ProvisionError> {
        let params = ControlParameters {
            shm_control_token: token.map(Bytes::copy_from_slice),
            ..Default::default()
        };
        self.ask_for(faces, from, params).await
    }

    async fn ask_for(
        &self,
        faces: &ShmFaces,
        from: Option<u64>,
        params: ControlParameters,
    ) -> Result<FaceId, ProvisionError> {
        assert!(faces.handles("shm://app"));
        let asks = faces.provision(ProvisionRequest {
            uri: "shm://app",
            params: &params,
            source_face: from.map(FaceId),
            engine: &self.engine,
        });
        asks.await.map(|made| {
            assert_eq!(made.remote_uri, "shm://app");
            made.face_id
        })
    }

    async fn ask(&self, faces: &ShmFaces, from: u64) -> Result<Made, ProvisionError> {
        let token = ndn_face_shm::mint_token().unwrap();
        let face = self.ask_with(faces, Some(from), Some(&token)).await?;
        Ok(Made { face, token })
    }

    fn has(&self, face: FaceId) -> bool {
        self.engine.faces().get(face).is_some()
    }

    fn shm_faces(&self) -> usize {
        let all = self.engine.faces().face_entries();
        all.iter().filter(|(_, k)| *k == FaceKind::Shm).count()
    }
}

/// The code a refusal is answered with, and its words.
fn refused<T>(got: Result<T, ProvisionError>) -> (u64, String) {
    match got {
        Ok(_) => panic!("a face was made"),
        Err(ProvisionError::BadParams(why)) => (400, why),
        Err(ProvisionError::Taken(why)) => (409, why),
        Err(ProvisionError::Full(why)) => (429, why),
        Err(ProvisionError::Server(why)) => (500, why),
    }
}

fn made<T>(got: Result<T, ProvisionError>) -> T {
    got.unwrap_or_else(|e| panic!("refused: {:?}", refused::<()>(Err(e))))
}

#[tokio::test]
async fn a_connection_has_one_shared_memory_face() {
    let f = Forwarder::with(2).await;
    let faces = ShmFaces::new(32);
    let first = made(f.ask(&faces, 1).await);
    assert_eq!(faces.holders(), [FaceId(1)]);

    let (code, why) = refused(f.ask(&faces, 1).await);
    assert_eq!(code, 409);
    assert!(why.contains("has its shared memory already"), "{why}");
    assert_eq!(f.shm_faces(), 1);
    made(f.ask(&faces, 2).await);

    // Once it is gone the connection may have another.
    f.engine.remove_face(first.face);
    assert_eq!(faces.holders(), [FaceId(2)]);
    made(f.ask(&faces, 1).await);
}

#[tokio::test]
async fn a_forwarder_makes_no_more_than_it_may() {
    let f = Forwarder::with(3).await;
    let faces = ShmFaces::new(2);
    for program in [1, 2] {
        made(f.ask(&faces, program).await);
    }
    let (code, why) = refused(f.ask(&faces, 3).await);
    assert_eq!(code, 429);
    assert!(
        why.contains("its 2 shared-memory connections") && why.contains("close a program"),
        "{why}"
    );
    // A program ends: its face goes with its connection, and there is room.
    f.engine.remove_face(FaceId(1));
    for _ in 0..1_000 {
        if f.shm_faces() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    made(f.ask(&faces, 3).await);
    let mut holders = faces.holders();
    holders.sort_by_key(|face| face.0);
    assert_eq!(holders, [FaceId(2), FaceId(3)]);
}

#[tokio::test(start_paused = true)]
async fn a_face_nobody_fetches_is_gone_after_ten_seconds() {
    let f = Forwarder::with(1).await;
    let faces = ShmFaces::new(1);
    let left = made(f.ask(&faces, 1).await);
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert!(f.has(left.face) && left.socket().exists());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!f.has(left.face) && !left.socket().exists());
    assert!(faces.holders().is_empty());

    // One that is fetched stays, and its socket goes at once.
    let kept = made(f.ask(&faces, 1).await);
    let (path, token) = (kept.socket(), kept.token);
    let fetches =
        tokio::task::spawn_blocking(move || ndn_face_shm::connect_fd_handoff(&path, &token));
    let client = fetches.await.unwrap().expect("the memory is handed over");
    assert!(client.has_channel_lanes());
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(f.has(kept.face) && !kept.socket().exists());
}

#[tokio::test]
async fn a_face_that_goes_before_it_is_fetched_takes_its_socket() {
    let f = Forwarder::with(1).await;
    let gone = made(f.ask(&ShmFaces::new(1), 1).await);
    assert!(gone.socket().exists());
    f.engine.remove_face(gone.face);
    for _ in 0..1_000 {
        if !gone.socket().exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("{} is left", gone.socket().display());
}

#[tokio::test]
async fn who_brings_no_token_gets_no_face() {
    let f = Forwarder::with(1).await;
    let faces = ShmFaces::new(32);
    for token in [None, Some(&b"short"[..]), Some(&[7; 33][..])] {
        let (code, why) = refused(f.ask_with(&faces, Some(1), token).await);
        assert_eq!(code, 400);
        assert!(why.contains("ndn_ipc_shm::install()"), "{why}");
    }
    assert!(f.shm_faces() == 0 && faces.holders().is_empty());
}

#[tokio::test]
async fn a_token_serves_one_face() {
    let f = Forwarder::with(2).await;
    let faces = ShmFaces::new(32);
    let first = made(f.ask(&faces, 1).await);
    let (code, why) = refused(f.ask_with(&faces, Some(2), Some(&first.token)).await);
    assert_eq!(code, 409);
    assert!(why.contains("make a new token"), "{why}");
    assert!(first.socket().exists(), "the first one's socket stands");
    assert!(f.shm_faces() == 1 && faces.holders() == [FaceId(1)]);
}

#[tokio::test]
async fn packets_longer_than_a_ring_carries_are_the_programs_mistake() {
    let f = Forwarder::with(1).await;
    let faces = ShmFaces::new(32);
    let params = ControlParameters {
        shm_control_token: Some(Bytes::copy_from_slice(&[7; 32])),
        mtu: Some(1 << 40),
        ..Default::default()
    };
    let (code, why) = refused(f.ask_for(&faces, Some(1), params).await);
    assert_eq!(code, 400);
    assert!(
        why.contains("1099511627776") && why.contains("smaller"),
        "{why}"
    );
    assert!(f.shm_faces() == 0 && faces.holders().is_empty());
}

#[tokio::test]
async fn a_judge_may_refuse_a_program() {
    let f = Forwarder::with(2).await;
    let judge = |from: FaceId| match from {
        FaceId(1) => Ok(()),
        _ => Err("Notes has its 4 shared-memory connections: close one first".to_owned()),
    };
    let faces = ShmFaces::with_judge(32, Arc::new(judge));
    made(f.ask(&faces, 1).await);
    let (code, why) = refused(f.ask(&faces, 2).await);
    assert_eq!(code, 429);
    assert!(why.starts_with("Notes has"), "{why}");
    assert!(f.shm_faces() == 1 && faces.holders() == [FaceId(1)]);
}

/// A shared-memory face is a program face by its transport, but one the forwarder opens for a
/// validated requester (a loopback TCP client) must not be: that client would otherwise launder
/// forged Data through it. A face for a program, or for an internal command, stays a program face.
#[tokio::test]
async fn a_shm_face_has_no_more_trust_than_its_requester() {
    const TCP: u64 = 2;
    let f = Forwarder::with(1).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
    let _client = client.unwrap();
    let (stream, _) = accepted.unwrap();
    let face = ndn_face::tcp_face_from_stream(FaceId(TCP), stream);
    f.engine.add_face(face, CancellationToken::new());

    let faces = ShmFaces::new(32);
    for (from, trust) in [
        (Some(TCP), FaceTrust::Validated),
        (Some(1), FaceTrust::Program),
        (None, FaceTrust::Program),
    ] {
        let token = ndn_face_shm::mint_token().unwrap();
        let face = made(f.ask_with(&faces, from, Some(&token)).await);
        let got = f.engine.faces().get(face).unwrap().trust();
        assert_eq!(got, trust, "for {from:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_from_same_connection_create_only_one_face() {
    let f = Arc::new(Forwarder::with(1).await);
    let faces = ShmFaces::new(32);
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let f = Arc::clone(&f);
        let faces = Arc::clone(&faces);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            f.ask(&faces, 1).await
        }));
    }
    let mut ok = 0usize;
    let mut taken = 0usize;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => ok += 1,
            Err(ProvisionError::Taken(_)) => taken += 1,
            Err(other) => panic!("unexpected refusal: {:?}", refused::<()>(Err(other))),
        }
    }
    assert_eq!(ok, 1, "one connection must get at most one SHM face");
    assert_eq!(taken, 7);
    assert_eq!(f.shm_faces(), 1);
    assert_eq!(faces.holders(), [FaceId(1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_cannot_exceed_faces_max() {
    let f = Arc::new(Forwarder::with(12).await);
    let faces = ShmFaces::new(3);
    let barrier = Arc::new(tokio::sync::Barrier::new(12));
    let mut tasks = Vec::new();
    for program in 1..=12u64 {
        let f = Arc::clone(&f);
        let faces = Arc::clone(&faces);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            f.ask(&faces, program).await
        }));
    }
    let mut ok = 0usize;
    let mut full = 0usize;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => ok += 1,
            Err(ProvisionError::Full(_)) => full += 1,
            Err(other) => panic!("unexpected refusal: {:?}", refused::<()>(Err(other))),
        }
    }
    assert_eq!(
        ok, 3,
        "global faces_max must never be exceeded under concurrency"
    );
    assert_eq!(full, 9);
    assert_eq!(f.shm_faces(), 3);
    assert_eq!(faces.holders().len(), 3);
}
