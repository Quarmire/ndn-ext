//! Live messages between programs of one device: a sender, one or four readers and a forwarder,
//! each a process of its own (this binary, run again with a role).
//!
//! | way | layer | how a frame gets from the sender to a reader |
//! |---|---|---|
//! | `core-shm` | `ndn-channel` | through the forwarder, on each program's shared-memory face |
//! | `core-socket` | `ndn-channel` | through the forwarder, on each program's socket |
//! | `heap-shm` | `ndn-heap` | the same as `core-shm` |
//! | `heap-ring` | `ndn-heap` | straight, on the sender's ring (`ndn-ring-host`); only asks and sessions cross the forwarder |
//!
//! | row | what |
//! |---|---|
//! | `paced` | `Latest`, one message each 1, 8, 16, 100 ms, all ways at the same time in worlds of their own, so that they meet the same load: `emit` to `get`, processor time and sleeps of all processes for a message |
//! | `fast` | as fast as they are taken, 3 s, one way after the other; `Latest` and `Reliable` |
//! | `idle` | nothing is sent: sleeps a second of each process, with no channel and with ten |
//! | `stop` | `Reliable`, 1 KiB each ms, two readers; one is stopped (`SIGSTOP`) for 15 s: how long the other hears nothing |
//! | `slow` | `Reliable`, 64 KiB (a frame each) every 10 ms, two readers; one takes a message each 1.5 s for 30 s: what the other gets |
//! | `memory` | 1 KiB as fast as it is taken, for 60 s, two readers, one of them stopped all the time: what that one shares with the forwarder, and each process's own memory every 5 s |
//!
//! Arguments are `key=value`: `rows`, `ways`, `readers` (`1,4`), `sizes` (`64,1024`), `gaps`
//! (`1,8,16,100`), `scale` (1.0: the length of the paced runs). Times are one way, by
//! `CLOCK_MONOTONIC`; nothing is pinned.
//!
//! `cargo run --release -p ndn-ipc-shm --features forwarder --example chan_local`

// The one clock of every process, and the signal that stops a reader.
#![allow(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("chan_local: Linux only (the ring is, and /proc is read)");
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use bytes::Bytes;
    use futures::StreamExt;
    use ndn_app::{Connection, IpcConnection};
    use ndn_channel::{Channels, Core, CoreFuture, Epoch, Found, Live, Object, Parties, Standing};
    use ndn_engine::EngineBuilder;
    use ndn_heap::{ChannelMode, EmitOptions, GetOptions, Heap, Node as HeapNode, Readers, Share};
    use ndn_ipc::ForwarderClient;
    use ndn_object::VersionName;
    use ndn_packet::{Data, Interest, Name};
    use ndn_policy::{Changed, PolicyId, Signer as Who};
    use ndn_refusal::{NextStep, Reason, Refused};
    use ndn_ring_host::{RingHost, RingHostConfig};
    use ndn_security::{
        Ed25519Signer, SecurityManager, SecurityProfile, SignedTrustContext, TrustSchema, Validator,
    };
    use ndn_signer::LocalSigner;
    use tokio::sync::watch;
    use tokio_util::sync::CancellationToken;

    fn name(uri: &str) -> Name {
        uri.parse().expect("a valid name")
    }

    fn mono_ns() -> u64 {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid timespec to fill.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime")
    }

    pub(super) fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let word = |i: usize| args.get(i).cloned().unwrap_or_default();
        let number = |i: usize| word(i).parse::<usize>().expect("a number");
        match word(0).as_str() {
            "forwarder" => runtime().block_on(forwarder(word(1))),
            "sender" => runtime().block_on(sender(word(1), word(2), number(3))),
            "reader" => runtime().block_on(reader(word(1), word(2), number(3), number(4))),
            _ => parent(&args),
        }
    }

    // ---- the forwarder --------------------------------------------------------------------------

    async fn forwarder(socket: String) {
        let (engine, shutdown) = EngineBuilder::new(Default::default())
            .security_profile(SecurityProfile::Disabled)
            .build()
            .await
            .expect("an engine");
        shutdown.detach();
        for group in ["/bob", "/alice"] {
            ndn_namespace::sync_group::carry(&engine, &name(group));
        }
        let cancel = CancellationToken::new();
        let handles = ndn_mgmt::MgmtHandles {
            face_provisioners: vec![ndn_ipc_shm::ShmFaces::new(32)],
            ..Default::default()
        };
        tokio::spawn(ndn_mgmt::mount_management(
            &engine,
            cancel.clone(),
            Arc::new(ndn_config::ForwarderConfig::default()),
            None,
            handles,
        ));
        let listener = ndn_face::local::IpcListener::bind(&socket).expect("the socket binds");
        tokio::spawn(ndn_mgmt::run_face_listener(
            listener,
            engine.clone(),
            cancel,
        ));
        println!("UP");
        let mut lines = lines();
        while let Some(line) = lines.recv().await {
            if line == "STATS" {
                let s = engine.side().stats();
                println!(
                    "S {} {} {} {} {} {}",
                    s.frames_in,
                    s.frames_out,
                    s.sink_full,
                    s.stream_held,
                    s.stream_stalled,
                    s.stream_demoted
                );
            }
        }
    }

    /// The lines of standard input; the process ends with it.
    fn lines() -> tokio::sync::mpsc::UnboundedReceiver<String> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
            std::process::exit(0);
        });
        rx
    }

    // ---- a program of either layer --------------------------------------------------------------

    /// What the channels ask of the data core, fixed: `/bob` writes, `/carol` reads.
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

    impl Core for Fixed {
        fn epoch_of(&self, _: &PolicyId) -> Epoch {
            let counters = self.counters.clone();
            Arc::new(move || counters.iter().map(|c| c.load(Ordering::SeqCst)).sum())
        }
        fn moved(&self) -> watch::Receiver<u64> {
            self.ticks.subscribe()
        }
        fn parties<'a>(
            &'a self,
            _: &'a PolicyId,
        ) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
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

    #[derive(Clone)]
    enum Place {
        Heap(Heap),
        Core(Live),
    }

    /// What must live as long as the program.
    #[allow(dead_code)]
    enum Keep {
        Heap(HeapNode),
        Core(Arc<Channels>),
    }

    async fn connection(way: &str, socket: &str) -> Arc<dyn Connection> {
        let shm = way != "core-socket";
        if shm {
            ndn_ipc_shm::install();
        }
        let client = ForwarderClient::connect(socket).await.expect("connects");
        assert_eq!(client.is_shm(), shm, "how the connection carries frames");
        Arc::new(IpcConnection::new(client))
    }

    /// Device `me` (0 sends) and `places` collections, over connections to the forwarder.
    async fn program(way: &str, socket: &str, me: usize, places: usize) -> (Vec<Place>, Keep) {
        if way.starts_with("core") {
            let device = match me {
                0 => name("/bob/phone"),
                i => name(&format!("/carol/tablet{i}")),
            };
            let key = device.clone().append("KEY").append("1");
            let signer = Ed25519Signer::from_seed(&[me as u8 + 1; 32], key.clone());
            let signer = Arc::new(LocalSigner::new(Arc::new(signer)));
            let core = Arc::new(Fixed {
                me: who(&key),
                counters: Default::default(),
                ticks: watch::Sender::new(0),
            });
            let over = connection(way, socket).await;
            let channels = Channels::open(core, signer, over, device, now_ms)
                .await
                .expect("the channels open");
            let at = |i| {
                Place::Core(channels.at(&PolicyId {
                    owner: name("/bob"),
                    pid: name(&format!("/bench{i}")),
                }))
            };
            return ((0..places).map(at).collect(), Keep::Core(channels));
        }
        let (device, keys, validator) = heap_device(me).await;
        let transport = ndn_heap::Transport {
            node: ndn_app::Node::from_connection(connection(way, socket).await),
            sync: connection(way, socket).await,
        };
        let config = ndn_heap::Config {
            first_look: Duration::from_millis(50),
            ..ndn_heap::Config::new()
        };
        let store = Arc::new(ndn_sync::MemoryStore::new());
        let node = HeapNode::start(transport, device, keys, validator, store, config)
            .await
            .expect("the node starts");
        node.attach_forwarder().expect("it carries frames");
        if way == "heap-ring" {
            node.attach_ring_host(Arc::new(RingHost::new(
                RingHostConfig {
                    local_only: true,
                    ..RingHostConfig::default()
                },
                None,
            )));
        }
        let mut made = Vec::new();
        for i in 0..places {
            let space = name(&format!("/alice/32=data/bench{i}"));
            let heap = if me == 0 {
                let share = Share {
                    readers: Readers::Anyone,
                    writers: vec![],
                };
                node.create(&space, share).await.expect("it is made")
            } else {
                let heap = node.open(&space).await.expect("it opens");
                while !heap.ready() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                heap
            };
            made.push(Place::Heap(heap));
        }
        (made, Keep::Heap(node))
    }

    fn heap_name(i: usize) -> Name {
        name(&format!("/alice/d{i}"))
    }

    /// The same keys and certificates in every process, from fixed seeds.
    async fn heap_device(me: usize) -> (Name, Arc<SecurityManager>, Arc<Validator>) {
        let ns = name("/alice");
        let root = SecurityManager::new();
        let root_key = ns.clone().append("KEY").append("root");
        root.generate_ed25519_from_seed(root_key.clone(), &[1; 32])
            .unwrap();
        let public = root.get_signer_sync(&root_key).unwrap().public_key();
        let anchor = root
            .issue_self_signed(&root_key, public.unwrap(), u64::MAX)
            .unwrap();
        let validator = Arc::new(Validator::new(TrustSchema::hierarchical()));
        let ctx = SignedTrustContext::hierarchical(ns);
        assert!(ctx.add_anchor(anchor));
        validator.adopt_context(Arc::new(ctx)).unwrap();
        let mut mine = None;
        for i in 0..5 {
            let keys = Arc::new(SecurityManager::new());
            let key = heap_name(i).append("KEY").append("1");
            let key = keys
                .generate_ed25519_from_seed(key, &[10 + i as u8; 32])
                .unwrap();
            let public = keys.get_signer_sync(&key).unwrap().public_key().unwrap();
            let year = 365 * 24 * 3600 * 1000;
            let cert = root.certify(&key, public, &root_key, year).await.unwrap();
            validator.cert_cache().insert(cert);
            if i == me {
                mine = Some(keys);
            }
        }
        (heap_name(me), mine.unwrap(), validator)
    }

    impl Place {
        async fn emit(&self, path: &Name, bytes: Bytes, reliable: bool) {
            match self {
                Place::Heap(heap) => {
                    let options = match reliable {
                        true => EmitOptions::reliable(),
                        false => EmitOptions::latest(),
                    };
                    heap.emit(path, bytes, options).await.expect("it is taken");
                }
                Place::Core(live) => {
                    let mode = match reliable {
                        true => ndn_channel::Mode::Reliable,
                        false => ndn_channel::Mode::Latest,
                    };
                    live.emit(path, bytes, mode).await.expect("it is taken");
                }
            }
        }
    }

    // Two of them a process.
    #[allow(clippy::large_enum_variant)]
    enum Items {
        Heap(ndn_heap::Items),
        Core(ndn_channel::Items),
    }

    impl Items {
        async fn of(place: &Place) -> Items {
            match place {
                Place::Heap(heap) => {
                    let options = GetOptions {
                        kept: false,
                        ..GetOptions::default()
                    };
                    let all = ndn_heap::Select::Prefix(Name::root());
                    Items::Heap(heap.get(all, options).expect("a member reads"))
                }
                Place::Core(live) => {
                    let all = ndn_channel::Select::Prefix(Name::root());
                    Items::Core(live.get(all).await.expect("a reader reads"))
                }
            }
        }

        /// The octets of the next message, or what a notice says.
        async fn next(&mut self) -> Result<Bytes, String> {
            match self {
                Items::Heap(items) => match items.next().await.expect("it goes on") {
                    Ok(got) => Ok(got.bytes),
                    Err(notice) => Err(format!("{notice:?}")),
                },
                Items::Core(items) => match items.next().await {
                    Some(Ok(ndn_channel::Got::Live(m))) => Ok(m.bytes),
                    Some(Ok(_)) => Err("kept".into()),
                    Some(Err(notice)) => Err(format!("{notice:?}")),
                    // The world is taken down, the forwarder first.
                    None => std::process::exit(0),
                },
            }
        }
    }

    // ---- a message ------------------------------------------------------------------------------

    const WARM: u32 = 0;
    /// The sequence of the messages that end a run.
    const END: u32 = u32::MAX;

    fn message(run: u32, seq: u32, size: usize) -> Bytes {
        let mut v = vec![0u8; size.max(16)];
        v[..4].copy_from_slice(&run.to_be_bytes());
        v[4..8].copy_from_slice(&seq.to_be_bytes());
        v[8..16].copy_from_slice(&mono_ns().to_be_bytes());
        Bytes::from(v)
    }

    fn read(m: &Bytes) -> (u32, u32, u64) {
        let four = |at: usize| u32::from_be_bytes(m[at..at + 4].try_into().unwrap());
        let stamp = u64::from_be_bytes(m[8..16].try_into().unwrap());
        (four(0), four(4), stamp)
    }

    /// `UP`; then it shows itself until `GO`; then `RUN <run> <reliable> <size> <gap µs> <count or 0>
    /// <ms>` answers `DONE <sent> <ns>`, and `END <run> <reliable>` tells the readers it
    /// ended, until `STOP`.
    async fn sender(way: String, socket: String, places: usize) {
        let (at, _keep) = program(&way, &socket, 0, places).await;
        println!("UP");
        let mut lines = lines();
        let paths: Vec<Name> = (0..14).map(|i| name(&format!("/c/{i}"))).collect();
        loop {
            for (i, place) in at.iter().enumerate() {
                for path in &paths {
                    place.emit(path, message(WARM, 0, 16), false).await;
                    if i == 0 {
                        place.emit(path, message(WARM, 0, 16), true).await;
                    }
                }
            }
            let wait = tokio::time::timeout(Duration::from_millis(50), lines.recv());
            if let Ok(Some(_)) = wait.await {
                break;
            }
        }
        while let Some(line) = lines.recv().await {
            let w: Vec<&str> = line.split(' ').collect();
            let n = |i: usize| w[i].parse::<u64>().expect("a number");
            let (run, reliable) = (n(1) as u32, w[2] == "1");
            if w[0] == "END" {
                // Until each reader has it: one may be asking again, or have lost it.
                let wait = Duration::from_millis(20);
                while tokio::time::timeout(wait, lines.recv()).await.is_err() {
                    at[0].emit(&paths[0], message(run, END, 16), reliable).await;
                }
                continue;
            }
            let (size, gap, count, ms) = (n(3) as usize, n(4), n(5), n(6));
            let start = Instant::now();
            let mut sent = 0u64;
            let mut due = tokio::time::Instant::now();
            loop {
                if (count > 0 && sent == count)
                    || (count == 0
                        && sent.is_multiple_of(64)
                        && start.elapsed().as_millis() as u64 >= ms)
                {
                    break;
                }
                if gap > 0 {
                    due += Duration::from_micros(gap);
                    tokio::time::sleep_until(due).await;
                }
                let path = &paths[sent as usize % if gap > 0 { 1 } else { paths.len() }];
                let bytes = message(run, sent as u32, size);
                at[0].emit(path, bytes, reliable).await;
                sent += 1;
            }
            println!("DONE {sent} {}", start.elapsed().as_nanos());
        }
    }

    /// How slowly a reader takes its messages, and until when.
    #[derive(Default)]
    struct Slow {
        ms: AtomicU64,
        until: AtomicU64,
    }

    /// `UP` once it heard each channel; then for each run
    /// `R <run> <got> <p50> <p99> <p99.9> <max> <longest pause> <notices...>`, times in ns.
    async fn reader(way: String, socket: String, me: usize, places: usize) {
        let (at, _keep) = program(&way, &socket, me, places).await;
        if let (Keep::Heap(node), true) = (&_keep, places > 0) {
            for i in 0..places {
                let space = name(&format!("/alice/32=data/bench{i}"));
                let modes = [ChannelMode::Latest, ChannelMode::Reliable];
                for mode in modes.into_iter().take(if i == 0 { 2 } else { 1 }) {
                    while let Err(_e) = node.ask_channel_in(&space, &heap_name(0), mode).await {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
        let heard = Arc::new(AtomicUsize::new(0));
        for place in at.iter().skip(1) {
            let (mut items, heard) = (Items::of(place).await, Arc::clone(&heard));
            tokio::spawn(async move {
                let mut first = true;
                loop {
                    if items.next().await.is_ok() && std::mem::take(&mut first) {
                        heard.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
        // `SLOW <ms> <for s>`: from the next run on it takes one message each `ms`.
        let mut asked = lines();
        let slow: Arc<Slow> = Arc::default();
        let told = Arc::clone(&slow);
        tokio::spawn(async move {
            while let Some(line) = asked.recv().await {
                let w: Vec<u64> = (line.split(' ').skip(1))
                    .map(|n| n.parse().expect("a number"))
                    .collect();
                told.until
                    .store(mono_ns() + w[1] * 1_000_000_000, Ordering::Relaxed);
                told.ms.store(w[0], Ordering::Relaxed);
            }
        });
        let Some(place) = at.first() else {
            println!("UP");
            std::future::pending::<()>().await;
            return;
        };
        let mut items = Items::of(place).await;
        let mut warm = 0;
        while warm < 200 || heard.load(Ordering::Relaxed) + 1 < places {
            warm += usize::from(items.next().await.is_ok());
        }
        println!("UP");
        let (mut run, mut ended) = (WARM, WARM);
        let mut late: Vec<u32> = Vec::new();
        let (mut last, mut pause) = (0u64, 0u64);
        let mut notices: BTreeMap<String, usize> = BTreeMap::new();
        loop {
            let m = match items.next().await {
                Ok(m) => m,
                Err(notice) => {
                    let word: String = notice
                        .chars()
                        .take_while(char::is_ascii_alphanumeric)
                        .collect();
                    *notices.entry(word).or_default() += 1;
                    continue;
                }
            };
            let now = mono_ns();
            let (of, seq, stamp) = read(&m);
            if of == WARM || of == ended {
                continue;
            }
            if of != run {
                (run, last, pause) = (of, now, 0);
                late.clear();
            }
            if seq == END {
                // A silence that lasted to the end counts.
                pause = pause.max(now - last);
                late.sort_unstable();
                let part = |p: f64| {
                    let i = ((late.len() as f64 * p) as usize).min(late.len().saturating_sub(1));
                    late.get(i).copied().unwrap_or(0)
                };
                println!(
                    "R {run} {} {} {} {} {} {pause} {notices:?}",
                    late.len(),
                    part(0.5),
                    part(0.99),
                    part(0.999),
                    part(1.0)
                );
                ended = run;
                notices.clear();
                continue;
            }
            late.push(u32::try_from(now.saturating_sub(stamp)).unwrap_or(u32::MAX));
            pause = pause.max(now - last);
            last = now;
            if now < slow.until.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(slow.ms.load(Ordering::Relaxed))).await;
            }
        }
    }

    // ---- the parent -----------------------------------------------------------------------------

    /// Processor time in ns and voluntary sleeps so far, of each thread.
    type Used = BTreeMap<std::ffi::OsString, [u64; 2]>;

    /// What was used between two looks. A thread that ended between them is not counted.
    fn between(before: &Used, after: &Used, of: usize) -> f64 {
        let was = |id| before.get(id).map_or(0, |used| used[of]);
        after
            .iter()
            .map(|(id, u)| u[of].saturating_sub(was(id)) as f64)
            .sum()
    }

    struct Kid {
        p: Child,
        to: ChildStdin,
        from: Receiver<String>,
    }

    impl Kid {
        fn new(args: &[String]) -> Kid {
            let mut p = Command::new(std::env::current_exe().expect("this program"))
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("it starts");
            let (tx, from) = channel();
            let out = p.stdout.take().expect("piped");
            std::thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    let _ = tx.send(line);
                }
            });
            let to = p.stdin.take().expect("piped");
            Kid { p, to, from }
        }

        fn say(&mut self, line: &str) {
            writeln!(self.to, "{line}").expect("it runs");
        }

        fn hear(&self, secs: u64) -> Option<Vec<String>> {
            let line = self.from.recv_timeout(Duration::from_secs(secs)).ok()?;
            Some(line.split(' ').map(str::to_owned).collect())
        }

        fn used(&self) -> Used {
            let mut used = Used::new();
            let tasks = std::fs::read_dir(format!("/proc/{}/task", self.p.id()));
            for task in tasks.expect("it runs").flatten() {
                let text = |file| std::fs::read_to_string(task.path().join(file));
                let ran = text("schedstat").unwrap_or_default();
                let ran = ran
                    .split(' ')
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
                let slept = text("status")
                    .unwrap_or_default()
                    .lines()
                    .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
                    .and_then(|n| n.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                used.insert(task.file_name(), [ran, slept]);
            }
            used
        }
    }

    impl Kid {
        fn proc(&self, file: &str) -> String {
            let path = format!("/proc/{}/{file}", self.p.id());
            std::fs::read_to_string(path).expect("it runs")
        }

        /// Its own memory (MiB): what it shares with nobody and is no file.
        fn own(&self) -> f64 {
            let text = self.proc("status");
            let own = text.lines().find_map(|l| l.strip_prefix("RssAnon:"));
            kib(own.expect("this kernel tells it")) / 1024.0
        }

        /// The shared memory it maps (MiB): all of it, and what of it was touched.
        fn shares(&self) -> [f64; 2] {
            let (mut all, mut shared) = ([0.0; 2], false);
            for line in self.proc("smaps").lines() {
                match line.split_once(':') {
                    Some(("Size", n)) if shared => all[0] += kib(n) / 1024.0,
                    Some(("Rss", n)) if shared => all[1] += kib(n) / 1024.0,
                    // The first line of a mapping: its addresses, …, its file.
                    _ if line.contains('-') => shared = line.contains("/memfd:"),
                    _ => {}
                }
            }
            all
        }

        fn signal(&self, signal: libc::c_int) {
            // SAFETY: a child of this process that was not waited for.
            unsafe { libc::kill(self.p.id() as libc::pid_t, signal) };
        }
    }

    /// `n` of `  <n> kB`.
    fn kib(text: &str) -> f64 {
        let n = text.split_whitespace().next();
        n.and_then(|n| n.parse().ok()).expect("a number")
    }

    impl Drop for Kid {
        fn drop(&mut self) {
            let _ = self.p.kill();
            let _ = self.p.wait();
        }
    }

    /// A forwarder, a sender and its readers.
    struct World {
        way: String,
        kids: Vec<Kid>,
        _dir: tempfile::TempDir,
    }

    impl World {
        fn new(way: &str, readers: usize, places: usize) -> World {
            let dir = tempfile::tempdir().expect("a directory");
            let socket = dir.path().join("f").display().to_string();
            let word = |w: &str| w.to_owned();
            let mut kids = vec![Kid::new(&[word("forwarder"), socket.clone()])];
            kids[0].hear(20).expect("the forwarder is up");
            let args = [
                word("sender"),
                word(way),
                socket.clone(),
                places.to_string(),
            ];
            kids.push(Kid::new(&args));
            kids[1].hear(60).expect("the sender is up");
            for i in 1..=readers {
                kids.push(Kid::new(&[
                    word("reader"),
                    word(way),
                    socket.clone(),
                    i.to_string(),
                    places.to_string(),
                ]));
            }
            for kid in &kids[2..] {
                let up = kid.hear(120);
                assert!(up.is_some(), "{way}: a reader heard nothing");
            }
            kids[1].say("GO");
            std::thread::sleep(Duration::from_millis(500));
            World {
                way: word(way),
                kids,
                _dir: dir,
            }
        }

        fn used(&self) -> Vec<Used> {
            self.kids.iter().map(Kid::used).collect()
        }

        fn stats(&mut self) -> Vec<u64> {
            self.kids[0].say("STATS");
            let told = self.kids[0].hear(10).expect("the forwarder answers");
            told[1..].iter().map(|n| n.parse().unwrap()).collect()
        }

        fn run(&mut self, job: &Job) -> Took {
            let (before, frames) = (self.used(), self.stats());
            let r = u8::from(job.reliable);
            self.kids[1].say(&format!(
                "RUN {} {r} {} {} {} {}",
                job.run, job.size, job.gap_us, job.count, job.ms
            ));
            let done = self.kids[1].hear(300).expect("the sender ends");
            let after = self.used();
            let sent: u64 = done[1].parse().unwrap();
            let took: f64 = done[2].parse().unwrap();
            self.kids[1].say(&format!("END {} {r}", job.run));
            let heard: Vec<Option<Vec<String>>> =
                self.kids[2..].iter().map(|kid| kid.hear(60)).collect();
            self.kids[1].say("STOP");
            let each = |of: usize| -> f64 {
                let all = before.iter().zip(&after);
                all.map(|(b, a)| between(b, a, of)).sum::<f64>() / sent as f64
            };
            let forwarded = self.stats()[0] - frames[0];
            Took {
                sent,
                rate: sent as f64 / (took / 1e9),
                cpu_us: each(0) / 1e3,
                sleeps: each(1),
                forwarded,
                heard,
            }
        }
    }

    #[derive(Clone)]
    struct Job {
        run: u32,
        reliable: bool,
        size: usize,
        gap_us: u64,
        count: u64,
        ms: u64,
    }

    struct Took {
        sent: u64,
        rate: f64,
        cpu_us: f64,
        sleeps: f64,
        forwarded: u64,
        heard: Vec<Option<Vec<String>>>,
    }

    impl Took {
        /// The number `i` of each reader's answer, sorted.
        fn all(&self, i: usize) -> Vec<f64> {
            let mut v: Vec<f64> = (self.heard.iter().flatten())
                .map(|w| w[i].parse().unwrap())
                .collect();
            v.sort_by(f64::total_cmp);
            v
        }

        /// `<p50> / <p99> / <p99.9> / <max>` in µs: the middle reader's half, the worst one's rest.
        fn late(&self) -> String {
            let us = |v: Vec<f64>, worst: bool| {
                let at = if worst { v.len() - 1 } else { v.len() / 2 };
                v.get(at).map_or("–".into(), |n| format!("{:.0}", n / 1e3))
            };
            if self.heard.iter().any(Option::is_none) {
                return "a reader did not end".into();
            }
            format!(
                "{} / {} / {} / {}",
                us(self.all(3), false),
                us(self.all(4), true),
                us(self.all(5), true),
                us(self.all(6), true)
            )
        }

        /// How much of what was sent the reader with the least got, and what the readers were told.
        fn arrived(&self) -> String {
            let least = self.all(2).first().copied().unwrap_or(0.0);
            let told: BTreeSet<String> = (self.heard.iter().flatten())
                .map(|w| w[8..].join(" "))
                .filter(|told| told != "{}")
                .collect();
            let told: Vec<String> = told.into_iter().collect();
            format!("{:.1} {}", 100.0 * least / self.sent as f64, told.join(" "))
        }
    }

    fn load() -> String {
        let text = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        text.split(' ').next().unwrap_or("?").to_owned()
    }

    fn parent(args: &[String]) {
        let get = |key: &str, default: &str| -> Vec<String> {
            let found = args
                .iter()
                .find_map(|a| a.strip_prefix(key)?.strip_prefix('='));
            let all = found.unwrap_or(default).split(',');
            all.map(str::to_owned).collect()
        };
        let numbers = |key: &str, default: &str| -> Vec<u64> {
            let all = get(key, default);
            all.iter().map(|n| n.parse().expect("a number")).collect()
        };
        let ways = get("ways", "core-shm,heap-shm,heap-ring");
        let (readers, sizes) = (numbers("readers", "1,4"), numbers("sizes", "64,1024"));
        let scale: f64 = get("scale", "1")[0].parse().expect("a number");
        for row in get("rows", "idle,stop,slow,fast,paced") {
            match row.as_str() {
                "paced" => paced(
                    &ways,
                    &readers,
                    &sizes,
                    &numbers("gaps", "1,8,16,100"),
                    scale,
                ),
                "fast" => fast(&ways, &readers, &sizes),
                "idle" => idle(&ways),
                "stop" => stop(&ways),
                "slow" => slow(&ways),
                "memory" => memory(&ways),
                other => panic!("no row {other}"),
            }
        }
    }

    fn paced(ways: &[String], readers: &[u64], sizes: &[u64], gaps: &[u64], scale: f64) {
        println!(
            "\n| paced | gap ms | octets | readers | p50 / p99 / p99.9 / max µs | arrived % | cpu µs a message | sleeps a message | frames through the forwarder | load |"
        );
        println!("|---|---|---|---|---|---|---|---|---|---|");
        for &r in readers {
            let mut worlds: Vec<World> = (ways.iter())
                .map(|way| World::new(way, r as usize, 1))
                .collect();
            let mut run = 0;
            for &size in sizes {
                for &gap in gaps {
                    run += 1;
                    let secs = match gap {
                        0..=1 => 10.0,
                        2..=8 => 20.0,
                        9..=16 => 30.0,
                        _ => 60.0,
                    };
                    let job = Job {
                        run,
                        reliable: false,
                        size: size as usize,
                        gap_us: gap * 1000,
                        count: (secs * scale * 1000.0 / gap as f64) as u64,
                        ms: 0,
                    };
                    let took: Vec<(String, Took)> = std::thread::scope(|s| {
                        let all: Vec<_> = (worlds.iter_mut())
                            .map(|w| {
                                let job = &job;
                                s.spawn(move || (w.way.clone(), w.run(job)))
                            })
                            .collect();
                        all.into_iter().map(|t| t.join().unwrap()).collect()
                    });
                    for (way, t) in took {
                        println!(
                            "| {way} | {gap} | {size} | {r} | {} | {} | {:.0} | {:.1} | {} | {} |",
                            t.late(),
                            t.arrived(),
                            t.cpu_us,
                            t.sleeps,
                            t.forwarded,
                            load()
                        );
                    }
                }
            }
        }
    }

    fn fast(ways: &[String], readers: &[u64], sizes: &[u64]) {
        println!(
            "\n| fast | mode | octets | readers | sent a second | arrived % | p50 / p99 / p99.9 / max µs | cpu µs a message | load |"
        );
        println!("|---|---|---|---|---|---|---|---|---|");
        for &r in readers {
            let mut worlds: Vec<World> = (ways.iter())
                .map(|way| World::new(way, r as usize, 1))
                .collect();
            let mut run = 0;
            for &size in sizes {
                for reliable in [false, true] {
                    run += 1;
                    for w in &mut worlds {
                        let t = w.run(&Job {
                            run,
                            reliable,
                            size: size as usize,
                            gap_us: 0,
                            count: 0,
                            ms: 3000,
                        });
                        println!(
                            "| {} | {} | {size} | {r} | {:.0} k | {} | {} | {:.2} | {} |",
                            w.way,
                            if reliable { "Reliable" } else { "Latest" },
                            t.rate / 1e3,
                            t.arrived(),
                            t.late(),
                            t.cpu_us,
                            load()
                        );
                    }
                }
            }
        }
    }

    fn idle(ways: &[String]) {
        println!(
            "\n| idle, 30 s | channels | sleeps a second: forwarder / sender / reader | cpu % of a core, all | load |"
        );
        println!("|---|---|---|---|---|");
        for places in [0, 10] {
            let worlds: Vec<World> = ways.iter().map(|way| World::new(way, 1, places)).collect();
            std::thread::sleep(Duration::from_secs(8));
            let before: Vec<_> = worlds.iter().map(World::used).collect();
            std::thread::sleep(Duration::from_secs(30));
            for (w, before) in worlds.iter().zip(before) {
                let after = w.used();
                let part = |i: usize, of: usize| between(&before[i], &after[i], of) / 30.0;
                let cpu: f64 = (0..3).map(|i| part(i, 0)).sum();
                println!(
                    "| {} | {places} | {:.1} / {:.1} / {:.1} | {:.3} | {} |",
                    w.way,
                    part(0, 1),
                    part(1, 1),
                    part(2, 1),
                    cpu / 1e7,
                    load()
                );
            }
        }
    }

    fn memory(ways: &[String]) {
        println!(
            "\n| memory | mode | the stopped one shares MiB: mapped, touched | own MiB after 5, 10, … 60 s: forwarder | sender | the other reader | load |"
        );
        println!("|---|---|---|---|---|---|---|");
        for way in ways {
            for reliable in [false, true] {
                let mut w = World::new(way, 2, 1);
                w.kids[3].signal(libc::SIGSTOP);
                w.kids[1].say(&format!("RUN 1 {} 1024 0 0 65000", u8::from(reliable)));
                let mut own = [const { Vec::new() }; 3];
                for _ in 0..12 {
                    std::thread::sleep(Duration::from_secs(5));
                    for (own, kid) in own.iter_mut().zip(&w.kids) {
                        own.push(format!("{:.1}", kid.own()));
                    }
                }
                let [mapped, touched] = w.kids[3].shares();
                println!(
                    "| {way} | {} | {mapped:.1}, {touched:.1} | {} | {} | {} | {} |",
                    if reliable { "Reliable" } else { "Latest" },
                    own[0].join(" "),
                    own[1].join(" "),
                    own[2].join(" "),
                    load()
                );
            }
        }
    }

    fn slow(ways: &[String]) {
        println!(
            "\n| slow | the other's longest pause ms | it got a second | what it was told | the slow one, later: told | forwarder: held, stalled, demoted | load |"
        );
        println!("|---|---|---|---|---|---|---|");
        for way in ways {
            let mut w = World::new(way, 2, 1);
            w.kids[3].say("SLOW 1500 30");
            let start = Instant::now();
            let t = w.run(&Job {
                run: 1,
                reliable: true,
                size: 64 << 10,
                gap_us: 10_000,
                count: 0,
                ms: 30_000,
            });
            let secs = start.elapsed().as_secs_f64();
            let s = w.stats();
            let of = |i: usize| t.heard[i].clone();
            let (got, pause, told) = of(0).map_or((0.0, 0.0, "did not end".into()), |v| {
                let n = |i: usize| v[i].parse::<f64>().unwrap();
                (n(2) / secs, n(7) / 1e6, v[8..].join(" "))
            });
            println!(
                "| {way} | {pause:.0} | {got:.1} | {told} | {} | {}, {}, {} | {} |",
                of(1).map_or("did not end".into(), |v| v[8..].join(" ")),
                s[3],
                s[4],
                s[5],
                load()
            );
        }
    }

    fn stop(ways: &[String]) {
        println!(
            "\n| stop | the other's longest pause ms | it got % | what it was told | the stopped one, later: got %, told | forwarder: held, stalled, demoted | load |"
        );
        println!("|---|---|---|---|---|---|---|");
        for way in ways {
            let mut w = World::new(way, 2, 1);
            let pid = w.kids[3].p.id() as libc::pid_t;
            let signals = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                // SAFETY: a child of this process that is waited for only after this thread ended.
                unsafe { libc::kill(pid, libc::SIGSTOP) };
                std::thread::sleep(Duration::from_secs(15));
                // SAFETY: as above.
                unsafe { libc::kill(pid, libc::SIGCONT) };
            });
            let t = w.run(&Job {
                run: 1,
                reliable: true,
                size: 1024,
                gap_us: 1000,
                count: 0,
                ms: 25_000,
            });
            signals.join().unwrap();
            let told = |i: usize| match &t.heard[i] {
                Some(v) => (
                    v[2].parse::<f64>().unwrap() * 100.0 / t.sent as f64,
                    v[7].parse::<f64>().unwrap() / 1e6,
                    v[8..].join(" "),
                ),
                None => (0.0, 0.0, "did not end".into()),
            };
            let (b, c, s) = (told(0), told(1), w.stats());
            println!(
                "| {way} | {:.0} | {:.1} | {} | {:.1}, {} | {}, {}, {} | {} |",
                b.1,
                b.0,
                b.2,
                c.0,
                c.2,
                s[3],
                s[4],
                s[5],
                load()
            );
        }
    }
}
