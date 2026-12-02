//! `ring_vs_plane`: the same-host channel ring (`RingHost`, SHAPES-RING stage 4) against the
//! shared-memory plane through a forwarder (channel.md §14.14), one-way latency and throughput,
//! with one and four readers, for frames of 64 B, 1 KiB, 8 KiB and 64 KiB.
//!
//! `cargo bench -p ndn-ring-host --bench ring_vs_plane`
//!
//! **The two paths.** (a) *ring*: a writer process offers a ring through `RingHost::offer_ring` and
//! sends through the `RingCarrier` it gets (`try_send_datagram`, `send_stream`); each reader is a
//! process that reads it directly (`RingHost::attach_ring`, the `RingReader`'s two lanes), no
//! forwarder anywhere. (b) *plane*: a forwarder process (an embedded `ForwarderEngine` with its side
//! table) makes one shared-memory face with channel lanes per app, the way ndn-fwd's `shm://`
//! provisioner does (`ShmFace::create_anon_channel`, the fds handed over the token-derived control
//! socket with `serve_fd_handoff` and received with `connect_fd_handoff`); a sender app and the
//! reader apps are processes holding the `ShmHandle`s (what `ndn-ipc-shm`'s data plane wraps:
//! `try_send_datagram`/`datagram_ready`/`send_stream`, `recv_datagram`/`recv_stream`); the route
//! is installed in the side table with the sender's face as source and the readers' faces as sinks
//! (`SideTable::install_live`, refreshed before every run). The forwarder reads each frame from the
//! sender's rings and writes it to every reader's lane: one copy in, one per reader out.
//!
//! **Harness**, as `ndn-face-shm`'s `ring_wake` bench: one process per role (this binary, re-run
//! with a role argument), each pinned with `taskset`; the writer and the readers on the cores of
//! `RG_CORES` (writer, then one per reader), a stamp of `CLOCK_MONOTONIC` in every frame, 2,000
//! warm-up frames then 20,000 timed, a frame every 20 us for the paced rows, back to back for
//! `RG_BACK_S` seconds (a probe sets the count) for the throughput rows, 50 end markers spaced
//! 200 us to end a datagram run, readers on the adaptive spin (the default of `RingFace`). The plane's
//! forwarder has cores of its own, `RP_FWD` (default `8,9`: not in `RG_CORES`, no SMT sibling of one),
//! so a path never shares a core with another role.
//!
//! **Frames** are channel-shaped and not sealed, as ndn-agent's `ring` bin: the marker, the
//! `ver|class|kind` octet (`0x20` datagram, `0x30` stream, kind data), the route id (8 octets,
//! what the forwarder routes on), then a sequence number and the stamp; no AEAD. A frame is as long as
//! the size says, header included. **Which sizes a path can carry** is read from the carriers, not
//! assumed: the ring carrier's datagram frame is at most 9,000 octets (`DATAGRAM_FRAME_MAX`) and the
//! plane's 8,951, so a 64 KiB frame is not a datagram on either path; both carry it on the stream
//! class (up to 131,072), which is why the stream rows exist.
//!
//! **Numbers.** Latency rows: per reader p50 and p99 of stamp-to-read over the timed frames; with
//! four readers the table gives the median of the readers' p50 and the worst reader's p99.
//! Throughput rows: the *writer* rate is frames sent over the time the writer took; the *delivered*
//! rate is what a reader got over the time from its first to its last frame (mean over readers);
//! *recv* is the fewest frames any reader got of those sent, in per cent; Gbit/s is the octets
//! delivered to **all** readers together. The datagram lane is lossy on both paths (the ring laps a
//! slow reader, the forwarder drops at a sink without room and counts `sink_full`, shown for the
//! plane); the stream lane is lossless and holds the writer.
//!
//! **The plane's datagram sender** waits for room as `ndn-ipc-shm`'s `send_side` does
//! (`try_send_datagram`, on `Full` `datagram_ready`, which spins 64 looks and then awaits the
//! ring's room pipe). The `plane-spin` path is the same sender looking again at once instead (datagram class,
//! back to back only), to tell the forwarder's rate from the sender's back-off. A paced row whose
//! sender could not keep the pace says so (`sender held to ... us/frame`): its latency then includes
//! the queue that built up.
//!
//! Environment: `RG_CORES` (default `6,7,56,57,24`), `RG_N` (20000), `RG_WARM` (2000), `RG_GAP_US`
//! (20), `RG_BACK_S` (2), `RG_READERS` (`1,4`), `RP_FWD` (`8,9`), `RP_PATHS` (`ring,plane,plane-spin`),
//! `RP_CLASSES` (`dgram,stream`), `RP_ROWS` (`paced,b2b`), `RP_OUT` (the Markdown file, default
//! `/tmp/ring34/ring-vs-plane.md`). Only the final table is printed; a role that fails says why in
//! the table. Linux only (the ring is).

// `clock_gettime` is the one unsafe call, the stamp every process of the machine agrees on.
#![allow(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {
    println!(
        "ring_vs_plane: Linux only (the ring is); on other targets use the shared-memory plane"
    );
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use ndn_engine::EngineBuilder;
    use ndn_engine::side::SideId;
    use ndn_face_shm::{
        ShmFace, ShmHandle, connect_fd_handoff, control_socket_path, mint_token, serve_fd_handoff,
    };
    use ndn_heap::wire::ring_name;
    use ndn_heap::{Carrier, CarrierHost, CarrierRefused, Name, RingItem, RingReader};
    use ndn_ring_host::{RingHost, RingHostConfig};
    use ndn_transport::{FaceId, SideRefused};
    use tokio_util::sync::CancellationToken;

    const SIZES: [(usize, &str); 4] = [
        (64, "64 B"),
        (1 << 10, "1 KiB"),
        (8 << 10, "8 KiB"),
        (64 << 10, "64 KiB"),
    ];
    /// The route id every frame names: what the forwarder routes on (the ring ignores it).
    const ROUTE: u64 = 0x5249_4e47_0000_0001;
    /// The sequence number of the frames that end a run.
    const END_SEQ: u32 = u32::MAX;
    /// A reader that has seen frames and then none for this long ends its run without an end marker.
    const IDLE: Duration = Duration::from_secs(3);
    /// Latency samples a reader keeps per run (the back-to-back rows do not use them).
    const SAMPLES: usize = 100_000;
    /// ndn-agent's baseline, SHAPES-RING §1: paced one-way p50 in us, one reader.
    const BASE_PACED: [f64; 4] = [11.4, 12.6, 13.7, 27.1];
    /// ndn-agent's baseline writer rate back to back, M frames/s, one reader and four readers.
    const BASE_B2B_1: [f64; 4] = [2.70, 2.08, 0.56, 0.08];
    const BASE_B2B_4: [f64; 4] = [0.16, 0.20, 0.08, 0.04];

    type R<T> = Result<T, String>;

    fn env<T: std::str::FromStr>(k: &str, d: T) -> T {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    }

    fn mono() -> u64 {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes the timespec it is given.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
        }
        out
    }

    /// A channel-shaped, unsealed frame: marker, `ver|class|kind`, route, sequence, stamp.
    fn frame(stream: bool, seq: u32, len: usize) -> Bytes {
        let mut v = vec![0u8; len.max(36)];
        v[1] = if stream { 0x30 } else { 0x20 };
        v[2..10].copy_from_slice(&ROUTE.to_be_bytes());
        v[10..14].copy_from_slice(&seq.to_le_bytes());
        v[14..22].copy_from_slice(&mono().to_le_bytes());
        Bytes::from(v)
    }

    fn pace(gap: u64) {
        if gap > 0 {
            let until = Instant::now() + Duration::from_micros(gap);
            while Instant::now() < until {
                std::hint::spin_loop()
            }
        }
    }

    fn runtime(workers: usize) -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("a runtime")
    }

    fn sender_name(tag: &str) -> Name {
        tag.parse().expect("a name")
    }

    // -----------------------------------------------------------------------------------------
    // The readers: one loop over any lane.
    // -----------------------------------------------------------------------------------------

    /// What a lane gave.
    enum Lane {
        Frame(Bytes),
        /// Frames the lane lost to this reader (the ring's lap or demotion).
        Lost(u64),
        Closed,
    }

    fn is_end(f: &[u8]) -> bool {
        f.len() >= 14 && u32::from_le_bytes([f[10], f[11], f[12], f[13]]) == END_SEQ
    }

    struct Tally {
        warm: u32,
        lat: Vec<u64>,
        got: u64,
        first: u64,
        last: u64,
    }

    impl Tally {
        fn new(warm: u32) -> Tally {
            Tally {
                warm,
                lat: Vec::new(),
                got: 0,
                first: 0,
                last: 0,
            }
        }

        fn data(&mut self, f: &[u8]) {
            let now = mono();
            if self.got == 0 {
                self.first = now;
            }
            self.last = now;
            self.got += 1;
            let seq = u32::from_le_bytes([f[10], f[11], f[12], f[13]]);
            if seq >= self.warm && self.lat.len() < SAMPLES {
                let stamp = u64::from_le_bytes(f[14..22].try_into().expect("8 octets"));
                self.lat.push(now.saturating_sub(stamp));
            }
        }

        /// `GOT <received> <p50 ns> <p99 ns> <lost> <span ns> <ended>`.
        fn line(mut self, lost: u64, ended: bool) -> String {
            self.lat.sort_unstable();
            let p = |q: f64| {
                self.lat
                    .get(
                        ((self.lat.len() as f64 * q) as usize)
                            .min(self.lat.len().saturating_sub(1)),
                    )
                    .copied()
                    .unwrap_or(0)
            };
            format!(
                "GOT {} {} {} {lost} {} {}",
                self.got,
                p(0.5),
                p(0.99),
                self.last.saturating_sub(self.first).max(1),
                u8::from(ended)
            )
        }
    }

    /// Read runs for ever: per run the frames until the end marker (or `IDLE` of silence), then
    /// `GOT ...`, then the rest of a datagram run's end markers drained.
    async fn read_runs<F, Fut>(next: F, stream: bool, warm: u32)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Lane>,
    {
        let mut carry: Option<Bytes> = None;
        loop {
            let (mut t, mut lost, mut ended) = (Tally::new(warm), 0u64, false);
            loop {
                let lane = match carry.take() {
                    Some(f) => Lane::Frame(f),
                    None if t.got == 0 => next().await,
                    None => match tokio::time::timeout(IDLE, next()).await {
                        Ok(lane) => lane,
                        Err(_) => break,
                    },
                };
                match lane {
                    // An end marker left over from a run before this one ends nothing.
                    Lane::Frame(f) if is_end(&f) && t.got == 0 => {}
                    Lane::Frame(f) if is_end(&f) => {
                        ended = true;
                        break;
                    }
                    Lane::Frame(f) => t.data(&f),
                    Lane::Lost(m) => lost += m,
                    Lane::Closed => return,
                }
            }
            println!("{}", t.line(lost, ended));
            if ended && !stream {
                loop {
                    match tokio::time::timeout(Duration::from_millis(30), next()).await {
                        Ok(Lane::Frame(f)) if !is_end(&f) => {
                            carry = Some(f);
                            break;
                        }
                        Ok(Lane::Frame(_) | Lane::Lost(_)) => {}
                        Ok(Lane::Closed) => return,
                        Err(_) => break,
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // The ring path.
    // -----------------------------------------------------------------------------------------

    /// The ring writer: offer, say `READY <secret> <datagram max> <stream max>`, then per
    /// `RUN <size> <n> <gap_us> <stream>` publish and say `DONE <ns>`; `QUIT` ends the ring.
    fn ring_writer(tag: &str, id: u64) {
        let rt = runtime(2);
        let host = RingHost::new(RingHostConfig::default(), None);
        let name = ring_name(&sender_name(tag), id, &[0; 8]);
        let offered = rt
            .block_on(host.offer_ring(&name, ROUTE, 9_000))
            .unwrap_or_else(|e| panic!("offer_ring: {e}"));
        let carrier = offered.carrier;
        println!(
            "READY {} {} {}",
            hex(&offered.secret),
            carrier.datagram_max(),
            carrier.stream_frame_max()
        );
        for l in std::io::stdin().lock().lines() {
            let l = l.expect("a line");
            if l == "QUIT" {
                break;
            }
            let w: Vec<u64> = l
                .split(' ')
                .skip(1)
                .filter_map(|x| x.parse().ok())
                .collect();
            let (size, n, gap, stream) = (w[0] as usize, w[1] as u32, w[2], w[3] != 0);
            let t0 = Instant::now();
            if stream {
                rt.block_on(async {
                    for seq in 0..n {
                        carrier
                            .send_stream(frame(true, seq, size))
                            .await
                            .unwrap_or_else(|e| panic!("send_stream: {e:?}"));
                        pace(gap);
                    }
                });
            } else {
                for seq in 0..n {
                    ring_datagram(&*carrier, frame(false, seq, size));
                    pace(gap);
                }
            }
            let ns = t0.elapsed().as_nanos();
            if stream {
                rt.block_on(async {
                    let _ = carrier.send_stream(frame(true, END_SEQ, size)).await;
                });
            } else {
                for _ in 0..50 {
                    ring_datagram(&*carrier, frame(false, END_SEQ, size));
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
            println!("DONE {ns}");
        }
        drop(carrier);
        drop(host);
    }

    fn ring_datagram(carrier: &dyn Carrier, f: Bytes) {
        loop {
            match carrier.try_send_datagram(f.clone()) {
                Ok(()) => return,
                Err(CarrierRefused::Full) => std::hint::spin_loop(),
                Err(e) => panic!("try_send_datagram: {e:?}"),
            }
        }
    }

    /// A ring reader: `RingHost::attach_ring`, then `READY`, then runs of one lane.
    fn ring_reader(tag: &str, id: u64, secret: [u8; 32], stream: bool, warm: u32) {
        let rt = runtime(1);
        rt.block_on(async {
            let host = RingHost::new(RingHostConfig::default(), None);
            let name = ring_name(&sender_name(tag), id, &[0; 8]);
            let attached = host
                .attach_ring(&name, secret)
                .await
                .unwrap_or_else(|e| panic!("attach_ring: {e}"));
            let reader: Box<dyn RingReader> = attached.reader;
            println!("READY");
            let reader = &*reader;
            read_runs(
                || async move {
                    let item = if stream {
                        reader.recv_stream().await
                    } else {
                        reader.recv_datagram().await
                    };
                    match item {
                        RingItem::Frame(f) => Lane::Frame(f),
                        RingItem::Gap { missed, .. } => Lane::Lost(missed),
                        RingItem::End { .. } => Lane::Closed,
                    }
                },
                stream,
                warm,
            )
            .await;
        });
    }

    // -----------------------------------------------------------------------------------------
    // The plane path.
    // -----------------------------------------------------------------------------------------

    /// The forwarder: an embedded engine. Commands: `FACE` (a shared-memory face with channel
    /// lanes: `FACE <id> <token>`), `ROUTE <src> <sink>...` (install or refresh, `OK`), `STATS`,
    /// `QUIT`.
    fn plane_forwarder(cores: usize) {
        let rt = runtime(cores);
        let engine = rt.block_on(async {
            let (engine, shutdown) = EngineBuilder::new(Default::default())
                .build()
                .await
                .expect("an engine");
            shutdown.detach();
            engine
        });
        println!("READY");
        for l in std::io::stdin().lock().lines() {
            let l = l.expect("a line");
            let mut w = l.split(' ');
            match w.next() {
                Some("FACE") => rt.block_on(async {
                    let id = engine.faces().alloc_id();
                    let (face, fds) = ShmFace::create_anon_channel(id).expect("a shm face");
                    let token = mint_token().expect("a token");
                    let path = control_socket_path(&token);
                    let _ = std::fs::remove_file(&path);
                    let listener = tokio::net::UnixListener::bind(&path).expect("control socket");
                    tokio::spawn(async move {
                        let _ = serve_fd_handoff(listener, token, fds).await;
                        let _ = std::fs::remove_file(&path);
                    });
                    engine.add_face(face, CancellationToken::new());
                    println!("FACE {} {}", id.0, hex(&token));
                }),
                Some("ROUTE") => {
                    let ids: Vec<u64> = w.filter_map(|x| x.parse().ok()).collect();
                    let faces = engine.faces();
                    let mut verdict = "OK".to_owned();
                    for sink in &ids[1..] {
                        if let Err(e) = engine.side().install_live(
                            SideId(ROUTE),
                            FaceId(ids[0]),
                            FaceId(*sink),
                            Duration::from_secs(300),
                            &faces,
                        ) {
                            verdict = format!("ERR {e}");
                        }
                    }
                    println!("{verdict}");
                }
                Some("STATS") => {
                    let s = engine.side().stats();
                    println!(
                        "STATS {} {} {} {} {} {} {} {} {}",
                        s.frames_in,
                        s.frames_out,
                        s.sink_full,
                        s.sink_error,
                        s.stream_held,
                        s.stream_demoted,
                        s.unrouted,
                        s.wrong_source,
                        s.malformed
                    );
                }
                Some("QUIT") => break,
                _ => {}
            }
        }
    }

    fn plane_connect(rt: &tokio::runtime::Runtime, token_hex: &str) -> ShmHandle {
        let token = unhex32(token_hex);
        let path = control_socket_path(&token);
        let handle = rt.block_on(async move {
            tokio::task::spawn_blocking(move || connect_fd_handoff(&path, &token))
                .await
                .expect("a join")
                .unwrap_or_else(|e| panic!("shm handoff: {e}"))
        });
        assert!(handle.open_channel(), "the face has no channel lanes");
        handle
    }

    async fn plane_send(h: &ShmHandle, stream: bool, spin: bool, f: &[u8]) {
        if stream {
            h.send_stream(f)
                .await
                .unwrap_or_else(|e| panic!("send_stream: {e:?}"));
            return;
        }
        // What `ndn-ipc-shm`'s `send_side` does for a datagram: wait for room, look again. The
        // plane's wait (`datagram_ready`) spins, then awaits the room pipe; `spin`
        // looks again at once instead, so what it measures is the forwarder's rate.
        loop {
            match h.try_send_datagram(f) {
                Ok(()) => return,
                Err(SideRefused::Full) if spin => std::hint::spin_loop(),
                Err(SideRefused::Full) => h
                    .datagram_ready()
                    .await
                    .unwrap_or_else(|e| panic!("datagram_ready: {e:?}")),
                Err(e) => panic!("try_send_datagram: {e:?}"),
            }
        }
    }

    /// The sender app: `READY <datagram max> <stream max>`, then `RUN` as the ring writer's.
    fn plane_sender(token: &str, spin: bool) {
        let rt = runtime(2);
        let handle = plane_connect(&rt, token);
        println!(
            "READY {} {}",
            handle.datagram_frame_max(),
            handle.stream_frame_max()
        );
        for l in std::io::stdin().lock().lines() {
            let l = l.expect("a line");
            if l == "QUIT" {
                break;
            }
            let w: Vec<u64> = l
                .split(' ')
                .skip(1)
                .filter_map(|x| x.parse().ok())
                .collect();
            let (size, n, gap, stream) = (w[0] as usize, w[1] as u32, w[2], w[3] != 0);
            let t0 = Instant::now();
            rt.block_on(async {
                for seq in 0..n {
                    plane_send(&handle, stream, spin, &frame(stream, seq, size)).await;
                    pace(gap);
                }
            });
            let ns = t0.elapsed().as_nanos();
            if stream {
                rt.block_on(plane_send(&handle, true, spin, &frame(true, END_SEQ, size)));
            } else {
                for _ in 0..50 {
                    rt.block_on(plane_send(
                        &handle,
                        false,
                        spin,
                        &frame(false, END_SEQ, size),
                    ));
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
            println!("DONE {ns}");
        }
    }

    /// A reader app: `READY`, then runs of one lane.
    fn plane_reader(token: &str, stream: bool, warm: u32) {
        let rt = runtime(1);
        let handle = plane_connect(&rt, token);
        println!("READY");
        let handle = &handle;
        rt.block_on(read_runs(
            || async move {
                let got = if stream {
                    handle.recv_stream().await
                } else {
                    handle.recv_datagram().await
                };
                match got {
                    Some((_, f)) => Lane::Frame(f),
                    None => Lane::Closed,
                }
            },
            stream,
            warm,
        ));
    }

    // -----------------------------------------------------------------------------------------
    // The parent: roles as processes, runs, tables.
    // -----------------------------------------------------------------------------------------

    struct Kid {
        stdin: ChildStdin,
        rx: Receiver<String>,
        err: Arc<Mutex<String>>,
        p: Child,
    }

    /// Run this binary as `role args...` on `core` (a `taskset` list). Its standard error is kept
    /// (the last 300 octets) for the table, never shown.
    fn kid(core: &str, args: &[String]) -> R<Kid> {
        let mut p = Command::new("taskset")
            .args(["-c", core])
            .arg(std::env::current_exe().map_err(|e| e.to_string())?)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn: {e}"))?;
        let (tx, rx) = channel();
        let out = p.stdout.take().ok_or("no stdout")?;
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let err = Arc::new(Mutex::new(String::new()));
        let (e2, stderr) = (err.clone(), p.stderr.take().ok_or("no stderr")?);
        std::thread::spawn(move || {
            for l in BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut s = e2.lock().expect("lock");
                s.push_str(&l);
                s.push(' ');
                let cut = s.len().saturating_sub(300);
                if cut > 0 {
                    let at = (cut..s.len()).find(|i| s.is_char_boundary(*i)).unwrap_or(0);
                    s.drain(..at);
                }
            }
        });
        Ok(Kid {
            stdin: p.stdin.take().ok_or("no stdin")?,
            rx,
            err,
            p,
        })
    }

    impl Kid {
        fn say(&mut self, line: &str) -> R<()> {
            self.stdin
                .write_all(format!("{line}\n").as_bytes())
                .map_err(|e| format!("{line}: {e} ({})", self.why()))
        }

        /// The next line that starts with `what`, within `secs`.
        fn want(&mut self, what: &str, secs: u64) -> R<String> {
            let end = Instant::now() + Duration::from_secs(secs);
            loop {
                let left = end.saturating_duration_since(Instant::now());
                match self.rx.recv_timeout(left) {
                    Ok(l) => {
                        if let Some(r) = l.strip_prefix(what) {
                            return Ok(r.trim().to_owned());
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        return Err(format!("no {what} within {secs} s ({})", self.why()));
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(format!("ended before {what} ({})", self.why()));
                    }
                }
            }
        }

        fn why(&self) -> String {
            self.err
                .lock()
                .map(|s| s.trim().to_owned())
                .unwrap_or_default()
        }

        /// Ask the role to end cleanly (a ring writer removes its socket), kill it if it does not.
        fn quit(mut self) {
            let _ = self.stdin.write_all(b"QUIT\n");
            let end = Instant::now() + Duration::from_secs(3);
            while Instant::now() < end {
                if matches!(self.p.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = self.p.kill();
            let _ = self.p.wait();
        }
    }

    impl Drop for Kid {
        fn drop(&mut self) {
            let _ = self.p.kill();
            let _ = self.p.wait();
        }
    }

    /// One reader's account of a run.
    struct RStat {
        got: u64,
        p50: f64,
        p99: f64,
        span_ns: f64,
        ended: bool,
    }

    /// What the forwarder counted during a run (plane only).
    #[derive(Clone, Copy, Default)]
    struct Fwd {
        sink_full: u64,
        stream_held: u64,
        stream_demoted: u64,
        refused: u64,
    }

    struct Row {
        count: u32,
        size: usize,
        writer_ns: f64,
        readers: Vec<RStat>,
        fwd: Option<Fwd>,
    }

    impl Row {
        fn writer_mps(&self) -> f64 {
            self.count as f64 / self.writer_ns * 1e3
        }
        fn recv_pct(&self) -> f64 {
            let least = self.readers.iter().map(|r| r.got).min().unwrap_or(0);
            100.0 * least as f64 / self.count as f64
        }
        fn delivered_mps(&self) -> f64 {
            self.readers
                .iter()
                .map(|r| r.got as f64 / r.span_ns * 1e3)
                .sum::<f64>()
                / self.readers.len() as f64
        }
        fn gbit(&self) -> f64 {
            self.readers
                .iter()
                .map(|r| r.got as f64 * self.size as f64 * 8.0 / r.span_ns)
                .sum()
        }
        fn p50(&self) -> f64 {
            let mut v: Vec<f64> = self.readers.iter().map(|r| r.p50).collect();
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        }
        fn p99(&self) -> f64 {
            self.readers.iter().map(|r| r.p99).fold(0.0, f64::max)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum Path {
        Ring,
        Plane,
        /// The plane with a sender that spins on a full ring instead of backing off.
        PlaneSpin,
    }

    /// One configuration's processes: the writer (or sender), its readers, and for the plane the
    /// forwarder and the face ids.
    struct Rig {
        plane: bool,
        stream: bool,
        w: Kid,
        rs: Vec<Kid>,
        fwd: Option<Kid>,
        src: u64,
        sinks: Vec<u64>,
        dgram_max: usize,
        stream_max: usize,
    }

    fn reader_core(cores: &[String], i: usize) -> &str {
        &cores[1 + i % (cores.len() - 1)]
    }

    fn rig(
        path: Path,
        stream: bool,
        k: usize,
        cores: &[String],
        fwd_cores: &str,
        warm: u32,
        serial: u64,
    ) -> R<Rig> {
        let exe_args = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_owned()).collect() };
        match path {
            Path::Ring => {
                let tag = format!("/ringbench/{}/{serial}", std::process::id());
                let mut w = kid(
                    &cores[0],
                    &exe_args(&["rwriter", &tag, &serial.to_string()]),
                )?;
                let ready = w.want("READY", 20)?;
                let f: Vec<&str> = ready.split(' ').collect();
                let (secret, dgram_max, stream_max) = (
                    f[0].to_owned(),
                    f[1].parse::<usize>().map_err(|e| e.to_string())?,
                    f[2].parse::<usize>().map_err(|e| e.to_string())?,
                );
                let mut rs = Vec::new();
                for i in 0..k {
                    let mut r = kid(
                        reader_core(cores, i),
                        &exe_args(&[
                            "rreader",
                            &tag,
                            &serial.to_string(),
                            &secret,
                            if stream { "1" } else { "0" },
                            &warm.to_string(),
                        ]),
                    )?;
                    r.want("READY", 20)?;
                    rs.push(r);
                }
                Ok(Rig {
                    plane: false,
                    stream,
                    w,
                    rs,
                    fwd: None,
                    src: 0,
                    sinks: Vec::new(),
                    dgram_max,
                    stream_max,
                })
            }
            Path::Plane | Path::PlaneSpin => {
                let ncores = fwd_cores.split(',').count().to_string();
                let mut fwd = kid(fwd_cores, &exe_args(&["pfwd", &ncores]))?;
                fwd.want("READY", 60)?;
                let face = |fwd: &mut Kid| -> R<(u64, String)> {
                    fwd.say("FACE")?;
                    let r = fwd.want("FACE", 20)?;
                    let (id, token) = r.split_once(' ').ok_or("a FACE line")?;
                    Ok((id.parse().map_err(|e| format!("{e}"))?, token.to_owned()))
                };
                let (src, token) = face(&mut fwd)?;
                let mut w = kid(
                    &cores[0],
                    &exe_args(&[
                        "psender",
                        &token,
                        if path == Path::PlaneSpin { "1" } else { "0" },
                    ]),
                )?;
                let ready = w.want("READY", 20)?;
                let (dm, sm) = ready.split_once(' ').ok_or("a READY line")?;
                let (dgram_max, stream_max) = (
                    dm.parse::<usize>().map_err(|e| e.to_string())?,
                    sm.parse::<usize>().map_err(|e| e.to_string())?,
                );
                let (mut rs, mut sinks) = (Vec::new(), Vec::new());
                for i in 0..k {
                    let (id, token) = face(&mut fwd)?;
                    let mut r = kid(
                        reader_core(cores, i),
                        &exe_args(&[
                            "preader",
                            &token,
                            if stream { "1" } else { "0" },
                            &warm.to_string(),
                        ]),
                    )?;
                    r.want("READY", 20)?;
                    rs.push(r);
                    sinks.push(id);
                }
                let mut rig = Rig {
                    plane: true,
                    stream,
                    w,
                    rs,
                    fwd: Some(fwd),
                    src,
                    sinks,
                    dgram_max,
                    stream_max,
                };
                rig.route()?;
                Ok(rig)
            }
        }
    }

    impl Rig {
        /// Install (or refresh the TTL of) the route: the sender's face is the source, the
        /// readers' faces the sinks.
        fn route(&mut self) -> R<()> {
            let Some(fwd) = self.fwd.as_mut() else {
                return Ok(());
            };
            let sinks: Vec<String> = self.sinks.iter().map(u64::to_string).collect();
            fwd.say(&format!("ROUTE {} {}", self.src, sinks.join(" ")))?;
            let verdict = fwd.want("", 20)?;
            if verdict == "OK" {
                Ok(())
            } else {
                Err(format!("the forwarder refused the route: {verdict}"))
            }
        }

        fn stats(&mut self) -> R<Fwd> {
            let Some(fwd) = self.fwd.as_mut() else {
                return Ok(Fwd::default());
            };
            fwd.say("STATS")?;
            let v: Vec<u64> = fwd
                .want("STATS", 20)?
                .split(' ')
                .filter_map(|x| x.parse().ok())
                .collect();
            Ok(Fwd {
                sink_full: v[2],
                stream_held: v[4],
                stream_demoted: v[5],
                refused: v[6] + v[7] + v[8] + v[3],
            })
        }

        fn limit(&self) -> usize {
            if self.stream {
                self.stream_max
            } else {
                self.dgram_max
            }
        }

        fn run(&mut self, size: usize, count: u32, gap: u64) -> R<Row> {
            self.route()?;
            let before = self.stats()?;
            self.w.say(&format!(
                "RUN {size} {count} {gap} {}",
                u8::from(self.stream)
            ))?;
            let done = self.w.want("DONE", 120)?;
            let writer_ns: f64 = done.parse().map_err(|e| format!("DONE {done}: {e}"))?;
            let mut readers = Vec::new();
            for r in &mut self.rs {
                let g = r.want("GOT", 30)?;
                let v: Vec<f64> = g.split(' ').filter_map(|x| x.parse().ok()).collect();
                readers.push(RStat {
                    got: v[0] as u64,
                    p50: v[1] / 1e3,
                    p99: v[2] / 1e3,
                    span_ns: v[4],
                    ended: v[5] != 0.0,
                });
            }
            let after = self.stats()?;
            let fwd = self.plane.then(|| Fwd {
                sink_full: after.sink_full - before.sink_full,
                stream_held: after.stream_held - before.stream_held,
                stream_demoted: after.stream_demoted - before.stream_demoted,
                refused: after.refused - before.refused,
            });
            Ok(Row {
                count,
                size,
                writer_ns,
                readers,
                fwd,
            })
        }

        fn finish(self) {
            for r in self.rs {
                drop(r);
            }
            self.w.quit();
            if let Some(f) = self.fwd {
                f.quit();
            }
        }
    }

    /// One cell of a table.
    #[derive(Clone)]
    enum Cell {
        Paced {
            p50: f64,
            p99: f64,
            recv: f64,
            /// What the sender took per frame, us: over the pace asked, it was held back.
            interval: f64,
        },
        B2b {
            writer: f64,
            delivered: f64,
            recv: f64,
            gbit: f64,
            fwd: Option<Fwd>,
        },
        Na(String),
    }

    /// (path, stream class, readers, size index) -> paced and back-to-back cells.
    type Cells = BTreeMap<(Path, bool, usize, usize), (Option<Cell>, Option<Cell>)>;

    #[allow(clippy::too_many_arguments)]
    fn measure(
        path: Path,
        stream: bool,
        k: usize,
        cells: &mut Cells,
        cores: &[String],
        fwd_cores: &str,
        (n, warm, gap, back_s): (u32, u32, u64, f64),
        rows: &str,
        serial: u64,
    ) {
        let mut put = |si: usize, paced: Option<Cell>, b2b: Option<Cell>| {
            let e = cells.entry((path, stream, k, si)).or_default();
            if paced.is_some() {
                e.0 = paced;
            }
            if b2b.is_some() {
                e.1 = b2b;
            }
        };
        let mut rig = match rig(path, stream, k, cores, fwd_cores, warm, serial) {
            Ok(r) => r,
            Err(e) => {
                for si in 0..SIZES.len() {
                    let na = Cell::Na(format!("could not be set up: {e}"));
                    put(si, Some(na.clone()), Some(na));
                }
                return;
            }
        };
        let mut failed: Option<String> = None;
        for (si, (size, _)) in SIZES.iter().enumerate() {
            if let Some(why) = &failed {
                let na = Cell::Na(format!("not run: {why}"));
                put(si, Some(na.clone()), Some(na));
                continue;
            }
            if *size > rig.limit() {
                let na = Cell::Na(format!(
                    "over the {} frame limit of {} octets",
                    if stream { "stream" } else { "datagram" },
                    rig.limit()
                ));
                put(si, Some(na.clone()), Some(na));
                continue;
            }
            let attempt = (|| -> R<(Option<Cell>, Option<Cell>)> {
                let paced = if rows.contains("paced") {
                    let row = rig.run(*size, n + warm, gap)?;
                    check(&row)?;
                    Some(Cell::Paced {
                        p50: row.p50(),
                        p99: row.p99(),
                        recv: row.recv_pct(),
                        interval: row.writer_ns / row.count as f64 / 1e3,
                    })
                } else {
                    None
                };
                let b2b = if rows.contains("b2b") {
                    let probe_n = if *size >= 8 << 10 { 5_000 } else { 20_000 };
                    let probe = rig.run(*size, probe_n, 0)?;
                    let count = ((back_s * probe.writer_mps() * 1e6) as u32).max(probe_n);
                    let row = rig.run(*size, count, 0)?;
                    check(&row)?;
                    Some(Cell::B2b {
                        writer: row.writer_mps(),
                        delivered: row.delivered_mps(),
                        recv: row.recv_pct(),
                        gbit: row.gbit(),
                        fwd: row.fwd,
                    })
                } else {
                    None
                };
                Ok((paced, b2b))
            })();
            match attempt {
                Ok((p, b)) => put(si, p, b),
                Err(e) => {
                    let na = Cell::Na(format!("failed: {e}"));
                    put(si, Some(na.clone()), Some(na));
                    failed = Some(e);
                }
            }
        }
        rig.finish();
    }

    /// A run in which a reader got nothing is a run that did not work.
    fn check(row: &Row) -> R<()> {
        for r in &row.readers {
            if r.got == 0 {
                return Err("a reader received no frame".to_owned());
            }
            if !r.ended && r.got < row.count as u64 / 2 {
                return Err("a reader saw no end marker and under half the frames".to_owned());
            }
        }
        Ok(())
    }

    fn cmd_line(program: &str, args: &[&str]) -> String {
        Command::new(program)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    }

    fn us(x: f64) -> String {
        format!("{x:.1}")
    }

    fn mps(x: f64) -> String {
        if x >= 0.1 {
            format!("{x:.2}")
        } else {
            format!("{x:.3}")
        }
    }

    fn pct(x: f64) -> String {
        if x >= 99.95 {
            "100".to_owned()
        } else {
            format!("{x:.1}")
        }
    }

    /// The Markdown report.
    fn report(
        cells: &Cells,
        readers: &[usize],
        head: &str,
        rows: &str,
        classes: &[bool],
        gap: u64,
    ) -> String {
        let mut out = String::new();
        out.push_str(head);
        let get = |path: Path, stream: bool, k: usize, si: usize| cells.get(&(path, stream, k, si));
        let paced = |path: Path, stream: bool, k: usize, si: usize| {
            get(path, stream, k, si).and_then(|c| c.0.clone())
        };
        let b2b = |path: Path, stream: bool, k: usize, si: usize| {
            get(path, stream, k, si).and_then(|c| c.1.clone())
        };
        let mut notes: Vec<String> = Vec::new();
        let mut na = |c: &Cell| -> String {
            if let Cell::Na(why) = c {
                let n = match notes.iter().position(|x| x == why) {
                    Some(i) => i + 1,
                    None => {
                        notes.push(why.clone());
                        notes.len()
                    }
                };
                format!("n/a [{n}]")
            } else {
                String::new()
            }
        };
        if rows.contains("paced") {
            for &stream in classes {
                out.push_str(&format!(
                    "\n### One-way latency, {} class, paced (p50 / p99 us)\n\n",
                    if stream { "stream" } else { "datagram" }
                ));
                out.push_str(
                    "| size | readers | ring | plane (forwarder) | plane / ring p50 | ndn-agent p50 (1 reader) |\n|---|---|---|---|---|---|\n",
                );
                for (si, (_, name)) in SIZES.iter().enumerate() {
                    for &k in readers {
                        let mut cell = |path| match paced(path, stream, k, si) {
                            Some(Cell::Paced {
                                p50,
                                p99,
                                recv,
                                interval,
                            }) => (
                                format!(
                                    "{} / {}{}{}",
                                    us(p50),
                                    us(p99),
                                    if recv < 99.9 {
                                        format!(" ({}% recv)", pct(recv))
                                    } else {
                                        String::new()
                                    },
                                    if interval > gap as f64 * 1.25 {
                                        format!(" [sender held to {interval:.0} us/frame]")
                                    } else {
                                        String::new()
                                    }
                                ),
                                Some(p50),
                            ),
                            Some(c) => (na(&c), None),
                            None => ("-".to_owned(), None),
                        };
                        let (r, rp) = cell(Path::Ring);
                        let (p, pp) = cell(Path::Plane);
                        let ratio = match (rp, pp) {
                            (Some(r), Some(p)) => format!("{:.1}x", p / r),
                            _ => "-".to_owned(),
                        };
                        let base = if k == 1 && !stream {
                            format!("{}", BASE_PACED[si])
                        } else {
                            "-".to_owned()
                        };
                        out.push_str(&format!(
                            "| {name} | {k} | {r} | {p} | {ratio} | {base} |\n"
                        ));
                    }
                }
            }
        }
        if rows.contains("b2b") {
            for &stream in classes {
                out.push_str(&format!(
                    "\n### Throughput, {} class, writer back to back\n\n\
                     writer = frames/s the writer got in (M/s); delivered = frames/s one reader got (M/s, mean of readers); recv = fewest frames any reader got (%); Gbit/s = octets delivered to all readers together; sink_full = frames the forwarder dropped at a sink without room (plane).\n\n",
                    if stream { "stream" } else { "datagram" }
                ));
                out.push_str(
                    "| size | readers | ring writer | ring delivered | ring recv | ring Gbit/s | plane writer | plane delivered | plane recv | plane Gbit/s | plane sink_full |\n|---|---|---|---|---|---|---|---|---|---|---|\n",
                );
                for (si, (_, name)) in SIZES.iter().enumerate() {
                    for &k in readers {
                        let mut cell = |path| match b2b(path, stream, k, si) {
                            Some(Cell::B2b {
                                writer,
                                delivered,
                                recv,
                                gbit,
                                fwd,
                            }) => vec![
                                mps(writer),
                                mps(delivered),
                                pct(recv),
                                format!("{gbit:.1}"),
                                fwd.map_or_else(String::new, |f| f.sink_full.to_string()),
                            ],
                            Some(c) => {
                                let m = na(&c);
                                vec![m.clone(), m.clone(), m.clone(), m.clone(), m]
                            }
                            None => vec!["-".to_owned(); 5],
                        };
                        let (r, p) = (cell(Path::Ring), cell(Path::Plane));
                        out.push_str(&format!(
                            "| {name} | {k} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                            r[0], r[1], r[2], r[3], p[0], p[1], p[2], p[3], p[4]
                        ));
                    }
                }
            }
            if classes.contains(&false) {
                out.push_str(
                    "\n### Against ndn-agent's baseline (SHAPES-RING §1), datagram class\n\n\
                     ndn-agent's figures are its `ring` bin's: paced p50 (1 reader) and the writer's rate back to back (M frames/s). Ours: the same two numbers on the same machine class, `ring_wake`'s harness; the writer column of the throughput table.\n\n",
                );
                out.push_str(
                    "| size | paced p50 us: ndn-agent | ring | plane | b2b 1 reader M/s: ndn-agent | ring | plane | b2b 4 readers M/s: ndn-agent | ring | plane |\n|---|---|---|---|---|---|---|---|---|---|\n",
                );
                for (si, (_, name)) in SIZES.iter().enumerate() {
                    let p50 = |path| match paced(path, false, 1, si) {
                        Some(Cell::Paced { p50, .. }) => us(p50),
                        Some(Cell::Na(_)) => "n/a".to_owned(),
                        _ => "-".to_owned(),
                    };
                    let w = |path, k| match b2b(path, false, k, si) {
                        Some(Cell::B2b { writer, .. }) => mps(writer),
                        Some(Cell::Na(_)) => "n/a".to_owned(),
                        _ => "-".to_owned(),
                    };
                    out.push_str(&format!(
                        "| {name} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                        BASE_PACED[si],
                        p50(Path::Ring),
                        p50(Path::Plane),
                        BASE_B2B_1[si],
                        w(Path::Ring, 1),
                        w(Path::Plane, 1),
                        BASE_B2B_4[si],
                        w(Path::Ring, 4),
                        w(Path::Plane, 4),
                    ));
                }
            }
            let mut counters = String::new();
            for &stream in classes {
                for (si, (_, name)) in SIZES.iter().enumerate() {
                    for &k in readers {
                        if let Some(Cell::B2b { fwd: Some(f), .. }) =
                            b2b(Path::Plane, stream, k, si)
                        {
                            counters.push_str(&format!(
                                "| {} | {name} | {k} | {} | {} | {} | {} |\n",
                                if stream { "stream" } else { "datagram" },
                                f.sink_full,
                                f.stream_held,
                                f.stream_demoted,
                                f.refused
                            ));
                        }
                    }
                }
            }
            if !counters.is_empty() {
                out.push_str(
                    "\n### Plane forwarder counters during the back-to-back runs (side table, probe and timed run)\n\n\
                     sink_full: datagram frames dropped at a sink without room; stream_held: stream frames the forwarder's stream lane waited for room for (held, not lost); stream_demoted: sinks demoted for holding the lane; other: `unrouted + wrong_source + malformed + sink_error`.\n\n\
                     | class | size | readers | sink_full | stream_held | stream_demoted | other |\n|---|---|---|---|---|---|---|\n",
                );
                out.push_str(&counters);
            }
            let mut spin = String::new();
            for (si, (_, name)) in SIZES.iter().enumerate() {
                for &k in readers {
                    match b2b(Path::PlaneSpin, false, k, si) {
                        Some(Cell::B2b {
                            writer,
                            delivered,
                            recv,
                            gbit,
                            fwd,
                        }) => spin.push_str(&format!(
                            "| {name} | {k} | {} | {} | {} | {gbit:.1} | {} |\n",
                            mps(writer),
                            mps(delivered),
                            pct(recv),
                            fwd.map_or(0, |f| f.sink_full)
                        )),
                        Some(c) => {
                            let m = na(&c);
                            spin.push_str(&format!(
                                "| {name} | {k} | {m} | {m} | {m} | {m} | {m} |\n"
                            ));
                        }
                        None => {}
                    }
                }
            }
            if !spin.is_empty() {
                out.push_str(
                    "\n### Datagram class through the plane, sender that spins on a full ring\n\n\
                     The plane's own sender waits for room with `datagram_ready` (64 looks, then the ring's room pipe, which the forwarder writes when it finds the ring empty). This variant looks again at once, so its rate is what the forwarder takes from one sender, not the sender's wait.\n\n\
                     | size | readers | writer M/s | delivered M/s | recv % | Gbit/s | sink_full |\n|---|---|---|---|---|---|---|\n",
                );
                out.push_str(&spin);
            }
        }
        if !notes.is_empty() {
            out.push_str("\nNotes:\n\n");
            for (i, n) in notes.iter().enumerate() {
                out.push_str(&format!("{}. {n}\n", i + 1));
            }
        }
        out
    }

    pub fn main() {
        let a: Vec<String> = std::env::args().skip(1).collect();
        let flag = |i: usize| a.get(i).is_some_and(|x| x == "1");
        match a.first().map(String::as_str) {
            Some("rwriter") => return ring_writer(&a[1], a[2].parse().expect("an id")),
            Some("rreader") => {
                return ring_reader(
                    &a[1],
                    a[2].parse().expect("an id"),
                    unhex32(&a[3]),
                    flag(4),
                    a[5].parse().expect("warm"),
                );
            }
            Some("pfwd") => return plane_forwarder(a[1].parse().expect("cores")),
            Some("psender") => return plane_sender(&a[1], flag(2)),
            Some("preader") => return plane_reader(&a[1], flag(2), a[3].parse().expect("warm")),
            _ => {}
        }
        // `cargo bench` passes `--bench`; the parent has no other argument.
        let cores: Vec<String> = env("RG_CORES", "6,7,56,57,24".to_owned())
            .split(',')
            .map(str::to_owned)
            .collect();
        assert!(
            cores.len() >= 2,
            "RG_CORES needs a writer core and a reader core"
        );
        let fwd_cores: String = env("RP_FWD", "8,9".to_owned());
        let (n, warm, gap) = (
            env("RG_N", 20_000u32),
            env("RG_WARM", 2_000u32),
            env("RG_GAP_US", 20u64),
        );
        let back_s: f64 = env("RG_BACK_S", 2.0);
        let readers: Vec<usize> = env("RG_READERS", "1,4".to_owned())
            .split(',')
            .filter_map(|x| x.parse().ok())
            .collect();
        let paths: String = env("RP_PATHS", "ring,plane,plane-spin".to_owned());
        let classes_s: String = env("RP_CLASSES", "dgram,stream".to_owned());
        let rows: String = env("RP_ROWS", "paced,b2b".to_owned());
        let out_path: String = env("RP_OUT", "/tmp/ring34/ring-vs-plane.md".to_owned());
        let classes: Vec<bool> = [(false, "dgram"), (true, "stream")]
            .iter()
            .filter(|(_, n)| classes_s.contains(n))
            .map(|(s, _)| *s)
            .collect();
        let load_before = cmd_line("uptime", &[]);
        let started = Instant::now();

        let mut cells = Cells::new();
        let mut serial = std::process::id() as u64 * 1_000;
        for (path, name) in [
            (Path::Ring, "ring"),
            (Path::Plane, "plane"),
            (Path::PlaneSpin, "plane-spin"),
        ] {
            if !paths.split(',').any(|p| p == name) {
                continue;
            }
            for &stream in &classes {
                // The spinning sender is a variant of the datagram sender: no stream class, no
                // paced rows (a paced sender never finds the ring full).
                if path == Path::PlaneSpin && (stream || !rows.contains("b2b")) {
                    continue;
                }
                let rows_here = if path == Path::PlaneSpin {
                    "b2b"
                } else {
                    &rows
                };
                for &k in &readers {
                    serial += 1;
                    measure(
                        path,
                        stream,
                        k,
                        &mut cells,
                        &cores,
                        &fwd_cores,
                        (n, warm, gap, back_s),
                        rows_here,
                        serial,
                    );
                }
            }
        }

        let load_after = cmd_line("uptime", &[]);
        let head = format!(
            "# ring vs plane: one-way latency and throughput\n\n\
             `cargo bench -p ndn-ring-host --bench ring_vs_plane` (release), {n} frames after {warm} warm-up per paced row, one every {gap} us; back to back {back_s} s per row.\n\n\
             - Host: {} ({} CPUs), {}\n\
             - Pinning (`taskset -c`): writer/sender core {}, readers on {} (one each, in order), plane forwarder on {fwd_cores} (its runtime has {} workers).\n\
             - Load before: `{load_before}`\n\
             - Load after: `{load_after}` (the run took {:.0} s)\n\
             - Frames: channel-shaped (marker, `ver|class|kind`, route id, sequence, CLOCK_MONOTONIC stamp), **not sealed** (no AEAD), as ndn-agent's `ring` bin.\n\
             - ring = `RingHost::offer_ring` carrier to readers on `RingHost::attach_ring`, no forwarder; plane = sender app, embedded `ForwarderEngine` with side table, reader apps, all on shared-memory faces with channel lanes (`ShmFace`/`ShmHandle`), route in the side table with the readers as sinks.\n",
            cmd_line("uname", &["-sr"]),
            cmd_line("nproc", &[]),
            cmd_line(
                "sh",
                &["-c", "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"]
            ),
            cores[0],
            cores[1..].join(","),
            fwd_cores.split(',').count(),
            started.elapsed().as_secs_f64(),
        );
        let text = report(&cells, &readers, &head, &rows, &classes, gap);
        if let Err(e) = std::fs::write(&out_path, &text) {
            eprintln!("could not write {out_path}: {e}");
        }
        print!("{text}");
    }
}
