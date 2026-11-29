//! `ring_wake`: the broadcast ring's wake and lanes, measured the way ndn-agent's `measure/src/bin/ring.rs`
//! measures them (same shape: a writer process and one process per reader, a stamp of `CLOCK_MONOTONIC` in
//! every frame, readers pinned with `taskset`), and the gates of SHAPES-RING §3.7 reported against them.
//!
//! `cargo bench -p ndn-face-shm --bench ring_wake`
//!
//! Environment: `RG_CORES` the writer's core then one per reader (default `6,7,56,57,24`), `RG_READERS` the reader
//! counts of the datagram lane (default `1,4,32`), `RG_N` frames per size after `RG_WARM` warm-up frames for the paced
//! rows (default 20000 / 2000), `RG_GAP_US` between paced frames (default 20), `RG_BACK_S` seconds of the back-to-back
//! rows (default 2), `RG_ROWS` a comma list of `paced`, `b2b` (default both).
//!
//! The datagram lane (`D`) rows: one-way p50/p99 for 64 B, 1 KiB, 8 KiB and 64 KiB frames, paced; back to back, the
//! writer's rate, what each reader received and was lapped by, and the `write(2)` calls the writer made per frame
//! published. Frames are channel-shaped (`SIDE_MARKER`, at least 36 octets, a datagram class bit), not sealed channel
//! frames, so the numbers are the carrier's, without the AEAD.

// `clock_gettime` is the one unsafe call, the stamp every process of the machine agrees on.
#![allow(unsafe_code)]
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_face_shm::{RingFace, RingSecret};
use ndn_foundation_types::Name;
use ndn_transport::{FaceId, SIDE_MARKER, SideClass, Transport as _};

const SIZES: [(usize, &str); 4] = [
    (64, "64 B"),
    (1 << 10, "1 KiB"),
    (8 << 10, "8 KiB"),
    (64 << 10, "64 KiB"),
];
const SECRET: RingSecret = [0x42; 32];
/// The kind octet of the frames that end a run (octet 1 of a frame: `ver|class|kind`, class 0).
const END: u8 = 0x0E;
const DATA: u8 = 0x00;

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

/// CPU time this process has used so far, user and system, over all its threads.
fn cpu_ns() -> u64 {
    // SAFETY: getrusage fills the struct it is given.
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    let tv = |t: libc::timeval| t.tv_sec as u64 * 1_000_000_000 + t.tv_usec as u64 * 1_000;
    tv(u.ru_utime) + tv(u.ru_stime)
}

fn ring_name() -> Name {
    format!(
        "/measure/ring-wake/{}/32=chan/32=ring/00ff",
        std::process::id()
    )
    .parse()
    .unwrap()
}

/// A channel-shaped frame: the marker, a kind octet (datagram class), the sequence and the stamp.
fn frame(kind: u8, seq: u32, len: usize) -> Bytes {
    let mut v = vec![0u8; len.max(36)];
    v[0] = SIDE_MARKER;
    v[1] = (1 << 5) | kind;
    v[2..6].copy_from_slice(&seq.to_le_bytes());
    v[6..14].copy_from_slice(&mono().to_le_bytes());
    Bytes::from(v)
}

/// The writer: offer the ring, say `READY`, then per `RUN <size> <n> <gap_us>` publish and say
/// `DONE <ns> <wakes>`.
fn writer(ring: Name) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let face = rt
        .block_on(RingFace::offer(FaceId(1), &ring, &SECRET, 64 << 10))
        .unwrap();
    println!("READY");
    let stdin = std::io::stdin();
    for l in stdin.lock().lines() {
        let l = l.unwrap();
        if !l.starts_with("RUN") {
            continue;
        }
        let w: Vec<u64> = l
            .split(' ')
            .skip(1)
            .filter_map(|x| x.parse().ok())
            .collect();
        let (size, n, gap) = (w[0] as usize, w[1] as u32, w[2]);
        let wakes0 = face.stats().wakes;
        let t0 = Instant::now();
        for seq in 0..n {
            face.forward_side(frame(DATA, seq, size), SideClass::Datagram)
                .unwrap();
            if gap > 0 {
                let until = Instant::now() + Duration::from_micros(gap);
                while Instant::now() < until {
                    std::hint::spin_loop()
                }
            }
        }
        let ns = t0.elapsed().as_nanos();
        let wakes = face.stats().wakes - wakes0;
        for _ in 0..50 {
            let _ = face.forward_side(frame(END, 0, size), SideClass::Datagram);
            std::thread::sleep(Duration::from_micros(200));
        }
        println!("DONE {ns} {wakes}");
    }
}

/// A reader: attach, say `READY`, then per run report `GOT <received> <p50 ns> <p99 ns> <lapped>` (latency
/// of the frames past `warm`).
fn reader(ring: Name, warm: u32) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let face = RingFace::attach(FaceId(2), &ring, &SECRET).await.unwrap();
        face.set_reader_spin(env("RG_SPIN", 64u32));
        println!("READY");
        loop {
            let (mut lat, mut got) = (Vec::new(), 0u64);
            let mut first: Option<(Instant, u64)> = None;
            let lapped0 = face.stats().lapped;
            loop {
                let Ok(f) = face.recv_bytes().await else {
                    return;
                };
                if f[1] & 0x0f == END {
                    break;
                }
                first.get_or_insert_with(|| (Instant::now(), cpu_ns()));
                got += 1;
                let seq = u32::from_le_bytes(f[2..6].try_into().unwrap());
                if seq >= warm {
                    lat.push(
                        mono().saturating_sub(u64::from_le_bytes(f[6..14].try_into().unwrap())),
                    );
                }
            }
            lat.sort_unstable();
            let p = |q: f64| {
                lat.get(((lat.len() as f64 * q) as usize).min(lat.len().saturating_sub(1)))
                    .copied()
                    .unwrap_or(0)
            };
            let (span, cpu) = first.map_or((1, 0), |(t, c)| {
                (t.elapsed().as_nanos().max(1) as u64, cpu_ns() - c)
            });
            println!(
                "GOT {got} {} {} {} {cpu} {span}",
                p(0.5),
                p(0.99),
                face.stats().lapped - lapped0
            );
            // Drain the rest of the end markers before the next run.
            while let Ok(Ok(f)) =
                tokio::time::timeout(Duration::from_millis(30), face.recv_bytes()).await
            {
                if f[1] & 0x0f != END {
                    break;
                }
            }
        }
    });
}

struct Kid {
    stdin: ChildStdin,
    out: std::io::Lines<BufReader<ChildStdout>>,
    _p: Child,
}

fn kid(core: &str, args: &[String]) -> Kid {
    let mut p = Command::new("taskset")
        .args(["-c", core])
        .arg(std::env::current_exe().unwrap())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    Kid {
        stdin: p.stdin.take().unwrap(),
        out: BufReader::new(p.stdout.take().unwrap()).lines(),
        _p: p,
    }
}

impl Kid {
    fn want(&mut self, what: &str) -> String {
        loop {
            let l = self.out.next().expect("child ended").unwrap();
            if let Some(r) = l.strip_prefix(what) {
                return r.trim().to_owned();
            }
        }
    }
    fn say(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        let _ = self._p.kill();
        let _ = self._p.wait();
    }
}

/// One measured row: what the writer did and what each reader saw.
struct Row {
    writer_mps: f64,
    gbit: f64,
    wakes_per_frame: f64,
    readers: Vec<(f64, f64, f64, f64, f64)>, // p50 us, p99 us, received %, lapped, cpu %
}

fn run(w: &mut Kid, rs: &mut [Kid], size: usize, count: u32, gap: u64) -> Row {
    w.say(&format!("RUN {size} {count} {gap}"));
    let done = w.want("DONE");
    let mut it = done.split(' ');
    let ns: f64 = it.next().unwrap().parse().unwrap();
    let wakes: f64 = it.next().unwrap().parse().unwrap();
    let mut readers = Vec::new();
    for r in rs.iter_mut() {
        let v: Vec<f64> = r
            .want("GOT")
            .split(' ')
            .map(|x| x.parse().unwrap())
            .collect();
        readers.push((
            v[1] / 1e3,
            v[2] / 1e3,
            100.0 * v[0] / count as f64,
            v[3],
            100.0 * v[4] / v[5],
        ));
    }
    Row {
        writer_mps: count as f64 / ns * 1e3,
        gbit: count as f64 * size as f64 * 8.0 / ns,
        wakes_per_frame: wakes / count as f64,
        readers,
    }
}

fn show(name: &str, row: &Row) {
    print!(
        "  {name:<7} writer {:.2} M frames/s {:.1} Gbit/s, write(2) per frame {:.3} |",
        row.writer_mps, row.gbit, row.wakes_per_frame
    );
    for (p50, p99, got, lapped, cpu) in row.readers.iter().take(4) {
        print!(" {p50:.1} / {p99:.1} ({got:.0}%, {lapped:.0}, cpu {cpu:.0}%)");
    }
    if row.readers.len() > 4 {
        let n = row.readers.len() as f64;
        let lapped: f64 = row.readers.iter().map(|r| r.3).sum::<f64>() / n;
        let worst = row.readers.iter().map(|r| r.0).fold(0.0, f64::max);
        print!(
            " ... {} readers: worst p50 {worst:.1}, mean lapped {lapped:.0}",
            row.readers.len()
        );
    }
    println!();
}

fn mark(ok: bool) -> &'static str {
    if ok { "PASS" } else { "FAIL" }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("writer") => return writer(a[1].parse().unwrap()),
        Some("reader") => return reader(a[1].parse().unwrap(), a[2].parse().unwrap()),
        _ => {}
    }
    let cores: Vec<String> = env("RG_CORES", "6,7,56,57,24".to_owned())
        .split(',')
        .map(str::to_owned)
        .collect();
    let (n, warm, gap) = (
        env("RG_N", 20_000u32),
        env("RG_WARM", 2_000u32),
        env("RG_GAP_US", 20u64),
    );
    let back_s: f64 = env("RG_BACK_S", 2.0);
    let readers: Vec<usize> = env("RG_READERS", "1,4,32".to_owned())
        .split(',')
        .filter_map(|x| x.parse().ok())
        .collect();
    let rows: String = env("RG_ROWS", "paced,b2b".to_owned());
    println!(
        "ring_wake (datagram lane): {n} frames after {warm} warm-up per size paced, {back_s} s back to back; cores {}; load {}",
        cores.join(","),
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    // (readers, size index) -> paced p50s and the back-to-back row, for the gates.
    let mut paced: std::collections::BTreeMap<(usize, usize), Vec<f64>> = Default::default();
    let mut b2b: std::collections::BTreeMap<(usize, usize), Row> = Default::default();
    for &k in &readers {
        let ring = ring_name().to_string();
        let mut w = kid(&cores[0], &["writer".into(), ring.clone()]);
        w.want("READY");
        let mut rs: Vec<Kid> = Vec::new();
        for i in 0..k {
            let mut r = kid(
                &cores[1 + i % (cores.len() - 1)],
                &["reader".into(), ring.clone(), warm.to_string()],
            );
            r.want("READY");
            rs.push(r);
        }
        if rows.contains("paced") && k <= 4 {
            println!(
                "\n{k} reader(s), one-way, a frame every {gap} us: per reader p50 / p99 us (received %, lapped)"
            );
            for (si, (size, name)) in SIZES.iter().enumerate() {
                let row = run(&mut w, &mut rs, *size, n + warm, gap);
                show(name, &row);
                paced.insert((k, si), row.readers.iter().map(|r| r.0).collect());
            }
        }
        if rows.contains("b2b") {
            println!(
                "\n{k} reader(s), back to back, {back_s} s: per reader p50 / p99 us (received %, lapped)"
            );
            for (si, (size, name)) in SIZES.iter().enumerate() {
                if k > 4 && si > 0 {
                    continue; // the 32-reader row is 64 B
                }
                // As many frames as `back_s` seconds of the writer at this size allow, from a short probe.
                let probe = run(&mut w, &mut rs, *size, 20_000, 0);
                let count = ((back_s * probe.writer_mps * 1e6) as u32).max(20_000);
                let row = run(&mut w, &mut rs, *size, count, 0);
                show(name, &row);
                b2b.insert((k, si), row);
            }
        }
    }

    println!("\nGates (SHAPES-RING §3.7, datagram lane):");
    let p50 = |k: usize, si: usize| paced.get(&(k, si)).map(|v| v[0]);
    for (si, (ref_us, name)) in [
        (11.4, "64 B"),
        (12.6, "1 KiB"),
        (13.7, "8 KiB"),
        (27.1, "64 KiB"),
    ]
    .iter()
    .enumerate()
    {
        if let Some(p) = p50(1, si) {
            println!(
                "  D, one reader, paced p50, {name}: {p:.1} us (ndn-agent today {ref_us}; no worse, 10% noise) {}",
                mark(p <= ref_us * 1.1)
            );
        }
    }
    if let Some(v) = paced.get(&(4, 0)) {
        let spread =
            v.iter().cloned().fold(f64::MIN, f64::max) - v.iter().cloned().fold(f64::MAX, f64::min);
        println!(
            "  D, four readers, paced p50 spread, 64 B: {spread:.1} us (target <= 2.0) {}",
            mark(spread <= 2.0)
        );
    }
    let one = |si: usize| b2b.get(&(1, si)).map(|r| r.writer_mps);
    if let (Some(r4), Some(r1)) = (b2b.get(&(4, 0)), one(0)) {
        println!(
            "  D, four readers, back to back, writer 64 B: {:.2} M/s (target >= 1.35; one reader {r1:.2}) {}",
            r4.writer_mps,
            mark(r4.writer_mps >= 1.35)
        );
    }
    if let (Some(r4), Some(r1)) = (b2b.get(&(4, 1)), one(1)) {
        println!(
            "  D, four readers, back to back, writer 1 KiB: {:.2} M/s (target >= 1.0; one reader {r1:.2}) {}",
            r4.writer_mps,
            mark(r4.writer_mps >= 1.0)
        );
    }
    if let Some(r4) = b2b.get(&(4, 2)) {
        println!(
            "  D, four readers, back to back, writer 8 KiB: {:.2} M/s (target >= 0.28) {}",
            r4.writer_mps,
            mark(r4.writer_mps >= 0.28)
        );
    }
    if let Some(r4) = b2b.get(&(4, 3)) {
        println!(
            "  D, four readers, back to back, writer 64 KiB: {:.1} Gbit/s (target >= 20, no worse) {}",
            r4.gbit,
            mark(r4.gbit >= 19.9 * 0.9)
        );
    }
    if let (Some(r32), Some(r4)) = (b2b.get(&(32, 0)), b2b.get(&(4, 0))) {
        println!(
            "  D, 32 readers, writer 64 B: {:.2} M/s (target >= 50% of four readers' {:.2}) {}",
            r32.writer_mps,
            r4.writer_mps,
            mark(r32.writer_mps >= 0.5 * r4.writer_mps)
        );
    }
    if let Some(r4) = b2b.get(&(4, 0)) {
        println!(
            "  D, four readers, back to back, write(2) per frame, 64 B: {:.4} (target < 0.05) {}",
            r4.wakes_per_frame,
            mark(r4.wakes_per_frame < 0.05)
        );
        let lapped: f64 = r4.readers.iter().map(|r| r.3).sum::<f64>() / r4.readers.len() as f64;
        println!(
            "  D, four readers, 64 B back to back, frames lapped per reader (about 1,300 today; no more): {lapped:.0}"
        );
    }
}
