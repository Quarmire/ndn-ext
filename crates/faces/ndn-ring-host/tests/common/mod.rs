//! What the host-level and node-level tests share: unique ring names, channel-shaped frames, a
//! forwarder with a controllable sink face, and bounded reads of a ring's lanes.

#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, ForwarderEngine};
use ndn_heap::{Name, RingItem, RingReader};
use ndn_transport::{FaceError, FaceId, FaceKind, SideClass, SideRefused, Transport};
use tokio_util::sync::CancellationToken;

/// A ring name no other test (or run) uses: its socket is in the user's real ring directory.
pub fn ring_name(tag: &str) -> (Name, u64) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = (std::process::id() as u64) << 32 | NEXT.fetch_add(1, Ordering::Relaxed);
    let sender: Name = format!("/ring-host-test/{}/{tag}", std::process::id())
        .parse()
        .unwrap();
    (ndn_heap::wire::ring_name(&sender, id, &[0; 8]), id)
}

/// A datagram-class channel frame of `len` octets for route `id`, tagged `n` (< 16).
pub fn datagram(id: u64, len: usize, n: u8) -> Bytes {
    let mut v = vec![n; len.max(36)];
    v[0] = 0x00;
    v[1] = 0x20; // ver 1 | class datagram | kind data
    v[2..10].copy_from_slice(&id.to_be_bytes());
    Bytes::from(v)
}

/// A stream-class channel frame of `len` octets for route `id`, tagged `n`.
pub fn stream(id: u64, len: usize, n: u8) -> Bytes {
    let mut v = vec![n; len.max(36)];
    v[0] = 0x00;
    v[1] = 0x30; // ver 1 | class stream | kind data
    v[2..10].copy_from_slice(&id.to_be_bytes());
    Bytes::from(v)
}

/// The tag octet of a frame made by [`datagram`] or [`stream`].
pub fn tag(frame: &Bytes) -> u8 {
    *frame.last().unwrap()
}

/// The next item of a lane within `secs`.
pub async fn next(reader: &dyn RingReader, stream: bool, secs: u64) -> RingItem {
    let read = async {
        if stream {
            reader.recv_stream().await
        } else {
            reader.recv_datagram().await
        }
    };
    tokio::time::timeout(Duration::from_secs(secs), read)
        .await
        .unwrap_or_else(|_| panic!("no item on the lane within {secs} s"))
}

/// Whether the lane yields nothing within `ms`.
pub async fn quiet(reader: &dyn RingReader, stream: bool, ms: u64) -> bool {
    let read = async {
        if stream {
            reader.recv_stream().await
        } else {
            reader.recv_datagram().await
        }
    };
    tokio::time::timeout(Duration::from_millis(ms), read)
        .await
        .is_err()
}

/// Wait for `done`, at most `secs`.
pub async fn eventually(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(secs),
            "gave up waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A forwarder, and the face ids its app faces took.
pub struct Forwarder {
    pub engine: ForwarderEngine,
    pub cancel: CancellationToken,
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Forwarder {
    pub async fn new() -> Forwarder {
        let (engine, shutdown) = EngineBuilder::new(Default::default())
            .build()
            .await
            .expect("an engine");
        shutdown.detach();
        Forwarder {
            engine,
            cancel: CancellationToken::new(),
        }
    }

    /// A face of the forwarder that stands for the node (the registrant of the ring's binding).
    pub fn registrant(&self) -> FaceId {
        let id = self.engine.faces().alloc_id();
        self.engine
            .add_face(Sink::new(id, 9_000).0, self.cancel.child_token());
        id
    }

    /// A sink face the test controls.
    pub fn sink(&self, limit: usize) -> (FaceId, Arc<SinkState>) {
        let id = self.engine.faces().alloc_id();
        let (face, state) = Sink::new(id, limit);
        self.engine.add_face(face, self.cancel.child_token());
        (id, state)
    }
}

/// What a [`Sink`] was told, and how it behaves.
#[derive(Default)]
pub struct SinkState {
    pub limit: AtomicUsize,
    pub full: AtomicBool,
    pub got: Mutex<Vec<Bytes>>,
}

/// A face that is a sink of a route: takes datagram frames of at most `limit` octets, or says it
/// has no room.
pub struct Sink {
    id: FaceId,
    state: Arc<SinkState>,
}

impl Sink {
    pub fn new(id: FaceId, limit: usize) -> (Sink, Arc<SinkState>) {
        let state = Arc::new(SinkState {
            limit: AtomicUsize::new(limit),
            ..SinkState::default()
        });
        (
            Sink {
                id,
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl Transport for Sink {
    fn id(&self) -> FaceId {
        self.id
    }

    fn kind(&self) -> FaceKind {
        FaceKind::App
    }

    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        std::future::pending().await
    }

    async fn send_bytes(&self, _wire: Bytes) -> Result<(), FaceError> {
        Ok(())
    }

    fn side_frame_max(&self) -> usize {
        self.state.limit.load(Ordering::SeqCst)
    }

    fn side_carries(&self, _class: SideClass) -> bool {
        true
    }

    fn side_room(&self, _class: SideClass) -> bool {
        !self.state.full.load(Ordering::SeqCst)
    }

    fn forward_side(&self, frame: Bytes, _class: SideClass) -> Result<(), SideRefused> {
        if self.state.full.load(Ordering::SeqCst) {
            return Err(SideRefused::Full);
        }
        self.state.got.lock().unwrap().push(frame);
        Ok(())
    }
}
