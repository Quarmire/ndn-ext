//! `ndn-channel` against `ndn-heap`, both in one program: the same emissions over the same
//! connection, the same link and the same two threads (one sends, one receives, each a runtime of
//! its own). What is counted does not depend on the load of the machine; no time is measured.
//!
//! | row | what | counts per message |
//! |---|---|---|
//! | `work` | no link: 14 messages leave in a frame (one at 1,024 octets), the frames are kept and then received; `Reliable` and `Latest` at 8 octets, `Latest` at 64 and 1,024 | user-mode instructions of the sending and of the receiving thread (`perf_event_open`) |
//! | `paced` | over a link: `Latest`, 64 octets, 1,000 a second | UDP datagrams and system calls each way, voluntary switches of each thread, instructions |
//! | `thr` | over a link: `Reliable`, 8 octets, as fast as they are taken, and the sender reads its own | the same |
//!
//! Arguments are `key=value` words: `rows` (`work,paced,thr`), `pairs` (5 for `work`, 10 else),
//! `msgs` (1,000,000, of a `work` run), `secs` (10 for `paced`, 3 for `thr`), `spread` (1: `paced`
//! and `thr` also compare heap with heap). A pair is heap and core one after the other, the order
//! turned round each time; the summary gives the median of the pairs' ratios core / heap.
//!
//! `taskset -c 10-13 target-shared/release/examples/chan_layers`

#![allow(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::StreamExt;
use ndn_app::{AppError, Connection, EngineAppExt, LpInfo, Node as AppNode, RouteEvents};
use ndn_channel::{Channels, Core, CoreFuture, Epoch, Found, Live, Object, Parties, Standing};
use ndn_engine::{EngineBuilder, ForwarderEngine};
use ndn_face_quic::{Link, LinkTransportConfig};
use ndn_heap::{
    ChannelMode, Config, EmitOptions, GetOptions, Heap, Node as HeapNode, Readers, Share,
};
use ndn_object::VersionName;
use ndn_packet::{Data, Interest, Name};
use ndn_policy::{Changed, PolicyId, Signer as Who};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{
    Certificate, Ed25519Signer, SecurityManager, SignedTrustContext, TrustSchema, Validator,
};
use ndn_signer::LocalSigner;
use ndn_sync::MemoryStore;
use ndn_transport::side_header::SideHeader;
use ndn_transport::{FaceId, SideClass, SideKind, SideRefused, Transport};
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;

#[path = "common/pair.rs"]
mod pair;
use pair::{Pair, connect};

fn name(uri: &str) -> Name {
    uri.parse().expect("a valid name")
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- counting -----------------------------------------------------------------------------------

/// The first 64 octets of `perf_event_attr` (its first published size).
#[repr(C)]
struct PerfAttr {
    kind: u32,
    size: u32,
    config: u64,
    period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup: u32,
    bp_type: u32,
    config1: u64,
}

/// The user-mode instructions of the thread that made it.
struct Instructions(libc::c_int);

impl Instructions {
    fn here() -> Instructions {
        let attr = PerfAttr {
            kind: 0,
            size: 64,
            config: 1,
            period: 0,
            sample_type: 0,
            read_format: 0,
            // exclude_kernel, exclude_hv
            flags: 1 << 5 | 1 << 6,
            wakeup: 0,
            bp_type: 0,
            config1: 0,
        };
        // SAFETY: `attr` is a whole structure of the size it names and outlives the call.
        let fd = unsafe { libc::syscall(libc::SYS_perf_event_open, &attr, 0, -1, -1, 0) };
        assert!(
            fd >= 0,
            "this machine lets no program count its own instructions ({}): see \
             kernel.perf_event_paranoid, or count on another machine",
            std::io::Error::last_os_error()
        );
        Instructions(fd as libc::c_int)
    }

    fn read(&self) -> u64 {
        let mut n = 0u64;
        // SAFETY: the kernel writes the 8 octets of the counter into `n`.
        let got = unsafe { libc::read(self.0, (&raw mut n).cast(), 8) };
        assert_eq!(got, 8, "the counter cannot be read");
        n
    }
}

impl Drop for Instructions {
    fn drop(&mut self) {
        // SAFETY: the descriptor is this value's own.
        unsafe { libc::close(self.0) };
    }
}

/// How often this thread gave up its processor by itself.
fn switches() -> u64 {
    // SAFETY: an all-zero `rusage` is a value of it, and the kernel fills it.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_THREAD, &mut usage), 0);
        usage
    };
    usage.ru_nvcsw as u64
}

// ---- a thread with a runtime --------------------------------------------------------------------

type Job = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()>>> + Send>;

/// One thread that runs everything of one device.
struct Lane {
    jobs: mpsc::UnboundedSender<Job>,
    rt: tokio::runtime::Handle,
}

impl Lane {
    fn new(label: &str) -> Lane {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        let (jobs, mut todo) = mpsc::unbounded_channel::<Job>();
        std::thread::Builder::new()
            .name(label.into())
            .spawn(move || {
                rt.block_on(async {
                    while let Some(job) = todo.recv().await {
                        job().await;
                    }
                });
            })
            .unwrap();
        Lane { jobs, rt: handle }
    }

    /// Run `job` on this thread, and wait for it.
    fn run<T: Send + 'static, F: Future<Output = T> + 'static>(
        &self,
        job: impl FnOnce() -> F + Send + 'static,
    ) -> T {
        let (done, back) = std::sync::mpsc::channel();
        let job: Job = Box::new(move || {
            Box::pin(async move {
                let _ = done.send(job().await);
            })
        });
        assert!(self.jobs.send(job).is_ok(), "the thread is gone");
        back.recv().expect("the job ended")
    }
}

// ---- the connection -----------------------------------------------------------------------------

/// Where the frames of a [`Wire`] go.
enum Way {
    /// To the other end in this process. While `held` names a class its data frames wait: one
    /// leaves per [`Wire::release`], into `kept`.
    Memory {
        peer: Mutex<Weak<Wire>>,
        held: Mutex<Option<SideClass>>,
        kept: Mutex<Vec<Bytes>>,
        room: AtomicBool,
        ready: Notify,
    },
    Link(Arc<Link>),
}

/// A device's connection: its packets go through the forwarder both share, its frames `way`.
struct Wire {
    inner: Arc<dyn Connection>,
    way: Way,
    inbox: Mutex<VecDeque<Bytes>>,
    came: Notify,
}

fn is_data(frame: &Bytes) -> bool {
    SideHeader::parse(frame).is_ok_and(|h| h.kind() == SideKind::Data)
}

/// The messages a data frame counts: the last octet of its header.
fn counted(frame: &Bytes) -> usize {
    if is_data(frame) {
        frame[19] as usize
    } else {
        0
    }
}

impl Wire {
    fn new(inner: Arc<dyn Connection>, link: Option<Arc<Link>>) -> Arc<Wire> {
        Arc::new(Wire {
            inner,
            way: match link {
                Some(link) => Way::Link(link),
                None => Way::Memory {
                    peer: Mutex::new(Weak::new()),
                    held: Mutex::new(None),
                    kept: Mutex::default(),
                    room: AtomicBool::new(false),
                    ready: Notify::new(),
                },
            },
            inbox: Mutex::default(),
            came: Notify::new(),
        })
    }

    fn joins(self: &Arc<Self>, other: &Arc<Self>) {
        for (a, b) in [(self, other), (other, self)] {
            if let Way::Memory { peer, .. } = &a.way {
                *locked(peer) = Arc::downgrade(b);
            }
        }
    }

    fn arrive(&self, frame: Bytes) {
        locked(&self.inbox).push_back(frame);
        self.came.notify_one();
    }

    /// Hold the data frames of `class` back, or none.
    fn hold(&self, class: Option<SideClass>) {
        if let Way::Memory { held, .. } = &self.way {
            *locked(held) = class;
        }
    }

    fn release(&self) {
        if let Way::Memory { room, ready, .. } = &self.way {
            room.store(true, Ordering::Release);
            ready.notify_one();
        }
    }

    fn kept(&self) -> usize {
        match &self.way {
            Way::Memory { kept, .. } => locked(kept).len(),
            Way::Link(_) => 0,
        }
    }

    fn take(&self) -> Vec<Bytes> {
        match &self.way {
            Way::Memory { kept, .. } => std::mem::take(&mut *locked(kept)),
            Way::Link(_) => Vec::new(),
        }
    }

    /// Offer `frame`; it comes back when there is no room for it.
    fn offer(&self, frame: Bytes, class: SideClass) -> Result<(), Bytes> {
        let Way::Memory {
            peer,
            held,
            kept,
            room,
            ..
        } = &self.way
        else {
            unreachable!("only frames in memory are offered");
        };
        match *locked(held) {
            None => {
                if let Some(peer) = locked(peer).upgrade() {
                    peer.arrive(frame);
                }
            }
            Some(held) => {
                if held == class && is_data(&frame) && !room.swap(false, Ordering::AcqRel) {
                    return Err(frame);
                }
                locked(kept).push(frame);
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Connection for Wire {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        self.inner.send(wire).await
    }
    async fn recv(&self) -> Option<Bytes> {
        self.inner.recv().await
    }
    async fn recv_with_meta(&self) -> Option<(Bytes, LpInfo)> {
        self.inner.recv_with_meta().await
    }
    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.inner.register_prefix(prefix).await
    }
    fn routes(&self) -> Option<RouteEvents> {
        self.inner.routes()
    }
    fn side_frame_max(&self) -> usize {
        match &self.way {
            Way::Memory { .. } => 1 << 20,
            Way::Link(link) => link.face.side_limits().stream_frame_max,
        }
    }
    fn side_sink_limit(&self, _: u64) -> Option<usize> {
        match &self.way {
            Way::Memory { .. } => None,
            Way::Link(link) => Some(link.face.side_limits().frame_max),
        }
    }
    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        match &self.way {
            Way::Memory { .. } => self.offer(frame, class).map_err(|_| SideRefused::Full),
            Way::Link(link) => link.face.forward_side(frame, class),
        }
    }
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), AppError> {
        match &self.way {
            Way::Memory { ready, .. } => {
                let mut frame = frame;
                while let Err(back) = self.offer(frame, class) {
                    frame = back;
                    ready.notified().await;
                }
                Ok(())
            }
            Way::Link(link) => {
                let sent = link.face.send_side(frame, class).await;
                sent.map_err(|_| AppError::Closed)
            }
        }
    }
    async fn side_ready(&self) {
        match &self.way {
            Way::Memory { room, ready, .. } => {
                while !room.load(Ordering::Acquire) {
                    ready.notified().await;
                }
            }
            Way::Link(link) => {
                let mut yields = 0;
                loop {
                    let limits = link.face.side_limits();
                    if limits.queued < limits.queue_max {
                        return;
                    }
                    if yields < 256 {
                        yields += 1;
                        tokio::task::yield_now().await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
            }
        }
    }
    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        loop {
            match &self.way {
                Way::Memory { .. } => {
                    let next = locked(&self.inbox).pop_front();
                    if let Some(frame) = next {
                        return Some((frame, FaceId(77)));
                    }
                    self.came.notified().await;
                }
                Way::Link(link) => {
                    let frame = tokio::select! {
                        frame = link.face.recv_bytes() => frame,
                        frame = link.face.recv_side_stream() => frame,
                    };
                    let frame = frame.ok()?;
                    if SideHeader::parse(&frame).is_ok() {
                        return Some((frame, FaceId(77)));
                    }
                }
            }
        }
    }
}

// ---- the core's data core ------------------------------------------------------------------------

/// What the channels ask of the data core, fixed: `/bob` writes, `/carol` reads. The epoch is the
/// sum of three counters, as the real one is.
struct Fixed {
    me: Who,
    counters: [Arc<AtomicU64>; 3],
    ticks: watch::Sender<u64>,
}

fn who(key: &Name) -> Who {
    Who {
        key: key.clone(),
        key_digest: [0; 32],
        device: Name::from_components(key.components()[..2].iter().cloned()),
        person: Name::from_components(key.components()[..1].iter().cloned()),
    }
}

impl Fixed {
    fn new(key: &Name) -> Arc<Fixed> {
        Arc::new(Fixed {
            me: who(key),
            counters: Default::default(),
            ticks: watch::Sender::new(0),
        })
    }
}

impl Core for Fixed {
    fn epoch_of(&self, _: &PolicyId) -> Epoch {
        let counters = self.counters.clone();
        Arc::new(move || counters.iter().map(|c| c.load(Ordering::SeqCst)).sum())
    }
    fn moved(&self) -> watch::Receiver<u64> {
        self.ticks.subscribe()
    }
    fn parties<'a>(&'a self, _: &'a PolicyId) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
        let parties = Parties {
            writers: BTreeSet::from([name("/bob")]),
            readers: BTreeSet::from([name("/carol")]),
        };
        Box::pin(async move { Ok((parties, 0)) })
    }
    fn me(&self) -> Result<Who, Refused> {
        Ok(self.me.clone())
    }
    fn stands(&self, _: &Who) -> Result<u64, Refused> {
        Ok(u64::MAX)
    }
    fn authenticate<'a>(
        &'a self,
        wire: &'a Bytes,
        _: &'a [Bytes],
    ) -> CoreFuture<'a, Result<Who, Refused>> {
        let key = match Interest::decode(wire.clone()) {
            Ok(i) => i.sig_info().and_then(|s| s.key_locator_name()),
            Err(_) => Data::decode(wire.clone())
                .ok()
                .and_then(|d| d.sig_info().and_then(|s| s.key_locator_name())),
        };
        let signer = key.map(|key| who(&key)).ok_or_else(|| Refused {
            reason: Reason::new(NextStep::FixRequest, 1),
            why: "it names no key".into(),
            retry_after_ms: None,
        });
        Box::pin(async move { signer })
    }
    fn chain(&self) -> Vec<Bytes> {
        Vec::new()
    }
    fn may_read<'a>(&'a self, _: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>> {
        Box::pin(async { Ok(()) })
    }
    fn take_changed(&self) -> Changed {
        Changed::These(Vec::new())
    }
    fn objects<'a>(
        &'a self,
        _: &'a PolicyId,
        _: Option<&'a [Name]>,
    ) -> CoreFuture<'a, Result<Option<Found>, Refused>> {
        Box::pin(async {
            Ok(Some(Found {
                objects: Vec::<Object>::new(),
                later: Vec::new(),
            }))
        })
    }
    fn together<'a>(
        &'a self,
        _: &'a PolicyId,
        _: &'a [Name],
    ) -> CoreFuture<'a, Result<Option<Standing>, Refused>> {
        Box::pin(async { Ok(None) })
    }
    fn value<'a>(
        &'a self,
        _: &'a PolicyId,
        _: &'a VersionName,
        _: bool,
    ) -> CoreFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async { Ok(Bytes::new()) })
    }
}

fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.expect("a clock after 1970").as_millis() as u64
}

// ---- both layers --------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Layer {
    Heap,
    Core,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum How {
    Latest,
    Reliable,
}

/// What a device sends and reads with.
#[derive(Clone)]
enum Side {
    Heap(Heap),
    Core(Live),
}

impl Side {
    async fn emit(&self, path: &Name, bytes: Bytes, how: How) {
        match self {
            Side::Heap(heap) => {
                let options = match how {
                    How::Latest => EmitOptions::latest(),
                    How::Reliable => EmitOptions::reliable(),
                };
                heap.emit(path, bytes, options).await.expect("it is taken");
            }
            Side::Core(live) => {
                let mode = match how {
                    How::Latest => ndn_channel::Mode::Latest,
                    How::Reliable => ndn_channel::Mode::Reliable,
                };
                live.emit(path, bytes, mode).await.expect("it is taken");
            }
        }
    }

    async fn items(&self) -> Items {
        match self {
            Side::Heap(heap) => {
                let everything = ndn_heap::Select::Prefix(Name::root());
                let options = GetOptions {
                    kept: false,
                    ..GetOptions::default()
                };
                Items::Heap(heap.get(everything, options).expect("a member reads"))
            }
            Side::Core(live) => {
                let everything = ndn_channel::Select::Prefix(Name::root());
                Items::Core(live.get(everything).await.expect("a reader reads"))
            }
        }
    }
}

// There are two of them, and a pointer more on one side would be counted.
#[allow(clippy::large_enum_variant)]
enum Items {
    Heap(ndn_heap::Items),
    Core(ndn_channel::Items),
}

impl Items {
    /// Whether the next item is a message (else it is a notice).
    async fn next(&mut self) -> bool {
        match self {
            Items::Heap(items) => match items.next().await.expect("it goes on") {
                Ok(got) => {
                    std::hint::black_box(&got);
                    true
                }
                Err(_) => false,
            },
            Items::Core(items) => match items.next().await.expect("it goes on") {
                Ok(got) => {
                    std::hint::black_box(&got);
                    true
                }
                Err(_) => false,
            },
        }
    }
}

/// A sender and a receiver of one layer, each on its thread.
struct Rig {
    s: Lane,
    r: Lane,
    tx: Side,
    wire: [Arc<Wire>; 2],
    items: Arc<tokio::sync::Mutex<Items>>,
    pair: Option<Pair>,
    _alive: Alive,
}

/// What must live as long as the rig.
struct Alive {
    _ctl: tokio::runtime::Runtime,
    _engine: ForwarderEngine,
    _cancel: CancellationToken,
    _nodes: Vec<Arc<HeapNode>>,
    _channels: Vec<Arc<Channels>>,
}

fn space() -> Name {
    name("/bob/32=data/bench")
}

/// The two devices, each certified by its person's root, which both know.
async fn devices() -> Vec<(Name, Arc<SecurityManager>, Arc<Validator>)> {
    let mut made: Vec<(Name, Arc<SecurityManager>, Certificate, Name, Certificate)> = Vec::new();
    for (person, device) in [("/bob", "/bob/phone"), ("/carol", "/carol/tablet")] {
        let (person, device) = (name(person), name(device));
        let root = SecurityManager::new();
        let root_key = person.clone().append("KEY").append("root");
        root.generate_ed25519(root_key.clone()).unwrap();
        let public = root.get_signer_sync(&root_key).unwrap().public_key();
        let anchor = root
            .issue_self_signed(&root_key, public.unwrap(), u64::MAX)
            .unwrap();
        let keys = Arc::new(SecurityManager::new());
        let key = keys
            .generate_ed25519(device.clone().append("KEY").append("1"))
            .unwrap();
        let public = keys.get_signer_sync(&key).unwrap().public_key().unwrap();
        let cert = root
            .certify(&key, public, &root_key, 365 * 24 * 3600 * 1000)
            .await
            .unwrap();
        made.push((device, keys, cert, person, anchor));
    }
    let validator = || {
        let validator = Arc::new(Validator::new(TrustSchema::hierarchical()));
        for (_, _, cert, person, anchor) in &made {
            let ctx = SignedTrustContext::hierarchical(person.clone());
            assert!(ctx.add_anchor(anchor.clone()));
            validator.adopt_context(Arc::new(ctx)).unwrap();
            validator.cert_cache().insert(cert.clone());
        }
        validator
    };
    (made.iter())
        .map(|(device, keys, ..)| (device.clone(), Arc::clone(keys), validator()))
        .collect()
}

fn heap_config() -> Config {
    let mut c = Config::new();
    c.settle = Duration::from_secs(3);
    c.svs.jitter_ms = 20;
    c.svs.suppression_period = Duration::from_millis(30);
    c.svs.sync_interval = Duration::from_secs(1);
    c
}

impl Rig {
    fn new(layer: Layer, over_link: bool) -> Rig {
        let (s, r) = (Lane::new("send"), Lane::new("recv"));
        let ctl = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ctl")
            .enable_all()
            .build()
            .unwrap();
        let cancel = CancellationToken::new();
        let pair = over_link.then(|| {
            let config = LinkTransportConfig::default();
            ctl.block_on(connect(&config, &r.rt, &s.rt))
        });
        let (engine, conns) = ctl.block_on(async {
            let built = EngineBuilder::new(Default::default()).build().await;
            let (engine, shutdown) = built.expect("an engine");
            shutdown.detach();
            for person in ["/bob", "/carol"] {
                ndn_namespace::sync_group::carry(&engine, &name(person));
            }
            let face = || engine.app_face(cancel.child_token()).connection;
            let conns = [[face(), face()], [face(), face()]];
            (engine, conns)
        });
        let [[s_conn, s_sync], [r_conn, r_sync]] = conns;
        let ends = |end: fn(&Pair) -> &Arc<Link>| pair.as_ref().map(|p| Arc::clone(end(p)));
        let wire = [
            Wire::new(s_conn, ends(|p| &p.tx)),
            Wire::new(r_conn, ends(|p| &p.rx)),
        ];
        wire[0].joins(&wire[1]);
        let (mut nodes, mut channels) = (Vec::new(), Vec::new());
        let sides: Vec<Side> = match layer {
            Layer::Core => {
                let p = PolicyId {
                    owner: name("/bob"),
                    pid: name("/bench"),
                };
                [(&s, "/bob/phone", 1u8), (&r, "/carol/tablet", 2)]
                    .into_iter()
                    .zip(&wire)
                    .map(|((lane, device, seed), wire)| {
                        let (device, wire) = (name(device), Arc::clone(wire));
                        let key = device.clone().append("KEY").append("1");
                        let opened = lane.run(move || async move {
                            let signer = Ed25519Signer::from_seed(&[seed; 32], key.clone());
                            let signer = Arc::new(LocalSigner::new(Arc::new(signer)));
                            Channels::open(Fixed::new(&key), signer, wire, device, now_ms).await
                        });
                        let opened = opened.expect("the channels open");
                        let live = opened.at(&p);
                        channels.push(opened);
                        Side::Core(live)
                    })
                    .collect()
            }
            Layer::Heap => {
                let devices = ctl.block_on(devices());
                let syncs = [s_sync, r_sync];
                for (((lane, wire), sync), (device, keys, validator)) in
                    [&s, &r].into_iter().zip(&wire).zip(syncs).zip(devices)
                {
                    let wire = Arc::clone(wire);
                    let node = lane.run(move || async move {
                        let transport = ndn_heap::Transport {
                            node: AppNode::from_connection(wire),
                            sync,
                        };
                        let store = Arc::new(MemoryStore::new());
                        let config = heap_config();
                        HeapNode::start(transport, device, keys, validator, store, config).await
                    });
                    nodes.push(Arc::new(node.expect("the node starts")));
                }
                let share = Share {
                    readers: Readers::Persons(vec![name("/bob"), name("/carol")]),
                    writers: vec![name("/carol")],
                };
                let (bob, carol) = (Arc::clone(&nodes[0]), Arc::clone(&nodes[1]));
                let mine = s.run(move || async move {
                    bob.attach_forwarder().expect("a connection with frames");
                    bob.create(&space(), share).await
                });
                let his = r.run(move || async move {
                    carol.attach_forwarder().expect("a connection with frames");
                    let opened = carol.open(&space()).await;
                    for mode in [ChannelMode::Latest, ChannelMode::Reliable] {
                        let mut tries = 0;
                        while let Err(e) = carol
                            .ask_channel_in(&space(), &name("/bob/phone"), mode)
                            .await
                        {
                            tries += 1;
                            assert!(tries < 300, "no channel: {e}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                    opened
                });
                vec![
                    Side::Heap(mine.expect("the space is made")),
                    Side::Heap(his.expect("the space opens")),
                ]
            }
        };
        let [tx, rx]: [Side; 2] = sides.try_into().ok().expect("two sides");
        let items = r.run(move || async move { rx.items().await });
        let rig = Rig {
            s,
            r,
            tx,
            wire,
            items: Arc::new(tokio::sync::Mutex::new(items)),
            pair,
            _alive: Alive {
                _ctl: ctl,
                _engine: engine,
                _cancel: cancel,
                _nodes: nodes,
                _channels: channels,
            },
        };
        for how in [How::Latest, How::Reliable] {
            rig.warm(how);
        }
        rig
    }

    /// Emit until the receiver hears it, and then for as long as the names of the paths are said.
    fn warm(&self, how: How) {
        let heard = Arc::new(AtomicUsize::new(0));
        let items = Arc::clone(&self.items);
        let count = Arc::clone(&heard);
        let reading = self.r.rt.spawn(async move {
            let mut items = items.lock().await;
            loop {
                if items.next().await {
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        let tx = self.tx.clone();
        self.s.run(move || async move {
            let paths = paths(PATHS);
            let mut after = 0;
            for _ in 0..3_000 {
                for path in &paths {
                    tx.emit(path, Bytes::from_static(&[1; 8]), how).await;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                after += usize::from(heard.load(Ordering::Relaxed) > 0);
                if after > 50 {
                    return;
                }
            }
            panic!("{how:?}: nothing was heard in 30 s");
        });
        std::thread::sleep(Duration::from_millis(200));
        reading.abort();
        std::thread::sleep(Duration::from_millis(20));
    }
}

const PATHS: usize = 14;

fn paths(n: usize) -> Vec<Name> {
    (0..n).map(|i| name(&format!("/c/{i}"))).collect()
}

// ---- work per message ---------------------------------------------------------------------------

/// The user-mode instructions of a message at the sender and at the receiver.
///
/// The frames are given one by one, each once the messages of the one before were read. A receiver
/// that got no processor for 100 ms since the last checkpoint holds the next message until another
/// comes, which stands behind it here: such a chunk is given to its end and not counted.
fn work(rig: &Rig, how: How, size: usize, messages: usize) -> [f64; 2] {
    let per_frame = if size >= 1_024 { 1 } else { PATHS };
    const CHUNK: usize = 1_000;
    let class = match how {
        How::Latest => SideClass::Datagram,
        How::Reliable => SideClass::Stream,
    };
    rig.wire[0].hold(Some(class));
    let (mut sent, mut read, mut done) = (0u64, 0u64, 0usize);
    // The first chunk is not counted.
    for chunk in 0..=messages.div_ceil(CHUNK * per_frame) {
        let (tx, wire) = (rig.tx.clone(), Arc::clone(&rig.wire[0]));
        let (cost, frames) = rig.s.run(move || async move {
            let (paths, payload) = (paths(per_frame), Bytes::from(vec![0xA5; size]));
            let counter = Instructions::here();
            let before = counter.read();
            for _ in 0..CHUNK {
                let kept = wire.kept();
                for path in &paths {
                    tx.emit(path, payload.clone(), how).await;
                }
                wire.release();
                while wire.kept() == kept {
                    tokio::task::yield_now().await;
                }
            }
            let cost = counter.read() - before;
            // What is still queued, and the checkpoint of the last frames.
            for _ in 0..30 {
                wire.release();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            (cost, wire.take())
        });
        let (items, wire) = (Arc::clone(&rig.items), Arc::clone(&rig.wire[1]));
        let layer = match &rig.tx {
            Side::Heap(_) => "heap",
            Side::Core(_) => "core",
        };
        let (cost_read, got) = rig.r.run(move || async move {
            let mut items = items.lock().await;
            let at = Arc::new(AtomicUsize::new(0));
            let stands = Arc::new(Notify::new());
            let (seen, says) = (Arc::clone(&at), Arc::clone(&stands));
            let watch = tokio::spawn(async move {
                loop {
                    let before = seen.load(Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    if seen.load(Ordering::Relaxed) == before {
                        says.notify_one();
                    }
                }
            });
            let counter = Instructions::here();
            let before = counter.read();
            let (mut due, mut got) = (0, 0);
            let mut frames = frames.into_iter();
            let began = std::time::Instant::now();
            let mut last;
            'all: while let Some(frame) = frames.next() {
                due += counted(&frame);
                at.fetch_add(1, Ordering::Relaxed);
                last = std::time::Instant::now();
                wire.arrive(frame);
                while got < due {
                    tokio::select! {
                        biased;
                        message = items.next() => got += usize::from(message),
                        () = stands.notified() => {
                            let (missing, after) = (due - got, last - began);
                            for frame in frames.by_ref() {
                                wire.arrive(frame);
                            }
                            let mut then = 0;
                            while let Ok(message) =
                                tokio::time::timeout(Duration::from_millis(500), items.next()).await
                            {
                                then += usize::from(message);
                            }
                            println!(
                                "{layer} held {missing} messages {after:?} after the chunk began, \
                                 and {then} came with the rest: not counted"
                            );
                            got = 0;
                            break 'all;
                        }
                    }
                }
            }
            watch.abort();
            (counter.read() - before, got)
        });
        if chunk > 0 && got > 0 {
            sent += cost;
            read += cost_read;
            done += got;
        }
    }
    rig.wire[0].hold(None);
    [sent as f64 / done as f64, read as f64 / done as f64]
}

// ---- work for the link --------------------------------------------------------------------------

const LINK_COUNTS: [&str; 12] = [
    "datagrams sent",
    "send calls",
    "datagrams received",
    "receive calls",
    "datagrams back",
    "send calls back",
    "datagrams back received",
    "receive calls back",
    "switches of the sender",
    "switches of the receiver",
    "instructions of the sender",
    "instructions of the receiver",
];

/// `paced`: 1,000 messages a second of 64 octets, `Latest`; else `Reliable`, 8 octets, as fast as
/// they are taken, with a stream of its own at the sender. What each message cost, and how many
/// came a second.
fn link_work(rig: &Rig, paced: bool, secs: f64) -> ([f64; 12], f64) {
    let (how, size) = if paced {
        (How::Latest, 64)
    } else {
        (How::Reliable, 8)
    };
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicU64::new(0));
    let (items, count) = (Arc::clone(&rig.items), Arc::clone(&seen));
    let reading = rig.r.rt.spawn(async move {
        let mut items = items.lock().await;
        loop {
            if items.next().await {
                count.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let own = (!paced).then(|| {
        let tx = rig.tx.clone();
        rig.s.rt.spawn(async move {
            let mut own = tx.items().await;
            loop {
                own.next().await;
            }
        })
    });
    let (tx, over) = (rig.tx.clone(), Arc::clone(&stop));
    let sending = rig.s.rt.spawn(async move {
        let (paths, payload) = (paths(256), Bytes::from(vec![0xA5; size]));
        let mut tick = tokio::time::interval(Duration::from_millis(1));
        'all: loop {
            for path in &paths {
                if over.load(Ordering::Relaxed) {
                    break 'all;
                }
                if paced {
                    tick.tick().await;
                }
                tx.emit(path, payload.clone(), how).await;
            }
            if !paced {
                tokio::task::yield_now().await;
            }
        }
    });
    std::thread::sleep(Duration::from_millis(500));
    let pair = rig.pair.as_ref().expect("a link");
    let counters = || {
        let thread = || async { (switches(), Instructions::here()) };
        (rig.s.run(thread), rig.r.run(thread))
    };
    let snap = || (pair.tx.handle.quic_stats(), pair.rx.handle.quic_stats());
    let ((s_switches, s_work), (r_switches, r_work)) = counters();
    // Made on its thread, read from there too.
    let first = {
        let (s_work, r_work) = (Arc::new(s_work), Arc::new(r_work));
        let read = |lane: &Lane, work: &Arc<Instructions>| {
            let work = Arc::clone(work);
            lane.run(move || async move { work.read() })
        };
        let at = (read(&rig.s, &s_work), read(&rig.r, &r_work));
        (at, s_work, r_work)
    };
    let (a, n0) = (snap(), seen.load(Ordering::Relaxed));
    std::thread::sleep(Duration::from_secs_f64(secs));
    let (b, n1) = (snap(), seen.load(Ordering::Relaxed));
    let ((s_before, r_before), s_work, r_work) = first;
    let end = |lane: &Lane, work: Arc<Instructions>| {
        lane.run(move || async move { (switches(), work.read()) })
    };
    let (s_end, r_end) = (end(&rig.s, s_work), end(&rig.r, r_work));
    stop.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(300));
    sending.abort();
    reading.abort();
    if let Some(own) = own {
        own.abort();
    }
    std::thread::sleep(Duration::from_millis(100));
    let messages = (n1 - n0).max(1) as f64;
    let counts = [
        b.0.udp_tx.datagrams - a.0.udp_tx.datagrams,
        b.0.udp_tx.ios - a.0.udp_tx.ios,
        b.1.udp_rx.datagrams - a.1.udp_rx.datagrams,
        b.1.udp_rx.ios - a.1.udp_rx.ios,
        b.1.udp_tx.datagrams - a.1.udp_tx.datagrams,
        b.1.udp_tx.ios - a.1.udp_tx.ios,
        b.0.udp_rx.datagrams - a.0.udp_rx.datagrams,
        b.0.udp_rx.ios - a.0.udp_rx.ios,
        s_end.0 - s_switches,
        r_end.0 - r_switches,
        s_end.1 - s_before,
        r_end.1 - r_before,
    ];
    (counts.map(|n| n as f64 / messages), messages / secs)
}

// ---- the rows -----------------------------------------------------------------------------------

fn median(of: &[f64]) -> (f64, f64, f64) {
    let mut v = of.to_vec();
    v.sort_by(f64::total_cmp);
    let mid = v.len() / 2;
    let m = if v.len().is_multiple_of(2) {
        (v[mid - 1] + v[mid]) / 2.0
    } else {
        v[mid]
    };
    (m, v[0], v[v.len() - 1])
}

/// Run `measure` on `a` and `b` in turn, the order turned round each time, and print for each
/// count both medians and the median ratio b / a.
fn compare<const N: usize>(
    row: &str,
    counts: [&str; N],
    pairs: usize,
    [a, b]: [(&str, &Rig); 2],
    measure: impl Fn(&Rig) -> [f64; N],
) {
    let mut of: [[Vec<f64>; 3]; N] = std::array::from_fn(|_| Default::default());
    for i in 0..pairs {
        let (x, y) = if i % 2 == 0 {
            let x = measure(a.1);
            (x, measure(b.1))
        } else {
            let y = measure(b.1);
            (measure(a.1), y)
        };
        for (n, of) in of.iter_mut().enumerate() {
            of[0].push(x[n]);
            of[1].push(y[n]);
            if x[n] > 0.0 {
                of[2].push(y[n] / x[n]);
            }
        }
    }
    for (count, [x, y, ratio]) in counts.iter().zip(of) {
        if ratio.is_empty() {
            continue;
        }
        let ((x, ..), (y, ..), (m, lo, hi)) = (median(&x), median(&y), median(&ratio));
        println!(
            "{row:<18} {count:<30} {} {x:>9.3}  {} {y:>9.3}  ratio {m:.4} [{lo:.4}, {hi:.4}]",
            a.0, b.0
        );
    }
}

fn load() -> String {
    std::fs::read_to_string("/proc/loadavg").unwrap_or_default()
}

fn main() {
    let args: BTreeMap<String, String> = (std::env::args().skip(1))
        .map(|a| {
            let (k, v) = a.split_once('=').expect("arguments are key=value words");
            (k.to_owned(), v.to_owned())
        })
        .collect();
    let number = |k: &str, default: f64| args.get(k).map_or(default, |v| v.parse().unwrap());
    let rows = args.get("rows").map_or("work,paced,thr", String::as_str);
    println!("load at the start: {}", load().trim());
    let has = |row: &str| rows.split(',').any(|r| r == row);
    if has("work") {
        let (heap, core) = (Rig::new(Layer::Heap, false), Rig::new(Layer::Core, false));
        let (pairs, messages) = (number("pairs", 5.0) as usize, number("msgs", 1e6) as usize);
        for (how, size) in [
            (How::Reliable, 8),
            (How::Latest, 8),
            (How::Latest, 64),
            (How::Latest, 1_024),
        ] {
            compare(
                &format!("{how:?} {size} B"),
                ["instructions of the sender", "instructions of the receiver"],
                pairs,
                [("heap", &heap), ("core", &core)],
                |rig| work(rig, how, size, messages),
            );
        }
    }
    for (row, paced, secs) in [("paced", true, 10.0), ("thr", false, 3.0)] {
        if !has(row) {
            continue;
        }
        let (heap, core) = (Rig::new(Layer::Heap, true), Rig::new(Layer::Core, true));
        let (pairs, secs) = (number("pairs", 10.0) as usize, number("secs", secs));
        let measure = |rig: &Rig| {
            let (counts, rate) = link_work(rig, paced, secs);
            println!("    {row}: {rate:.0} messages a second");
            counts
        };
        compare(
            row,
            LINK_COUNTS,
            pairs,
            [("heap", &heap), ("core", &core)],
            measure,
        );
        if number("spread", 1.0) != 0.0 {
            let other = Rig::new(Layer::Heap, true);
            compare(
                &format!("{row}, heap twice"),
                LINK_COUNTS,
                pairs,
                [("heap", &heap), ("heap", &other)],
                measure,
            );
        }
    }
    println!("load at the end: {}", load().trim());
}
