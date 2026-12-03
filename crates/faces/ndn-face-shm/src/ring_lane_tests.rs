//! The reliable stream lane of the broadcast ring (SHAPES-RING §3.4–§3.6, stage 2): the writer held
//! by its slowest live reader, per-reader cursors, demotion and its clocks, re-admission, the relay
//! slot's declared wait, and what a reader that lies about its cursor can and cannot do. A child
//! module of [`broadcast`](super): it reaches the ring's private words.

use super::*;
use std::sync::Arc;
use std::time::Duration;

fn attach_as(w: &BroadcastWriter, role: RingRole) -> BroadcastReader {
    BroadcastReader::from_fds(w.register_consumer_as(role, None).unwrap()).unwrap()
}

fn attach(w: &BroadcastWriter) -> BroadcastReader {
    attach_as(w, RingRole::Audience)
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// A frame whose first four octets are `n`, `len` octets long.
fn frame(n: u32, len: usize) -> Vec<u8> {
    let mut v = vec![(n % 251) as u8; len.max(4)];
    v[..4].copy_from_slice(&n.to_le_bytes());
    v
}

fn number(item: Option<StreamItem>) -> u32 {
    match item {
        Some(StreamItem::Frame(f)) => u32::from_le_bytes(f[..4].try_into().unwrap()),
        other => panic!("expected a frame, got {other:?}"),
    }
}

/// Read stream frames from `r` until `n` have come, returning their numbers; a gap fails.
async fn read_numbers(r: &BroadcastReader, n: u32) -> Vec<u32> {
    let mut got = Vec::new();
    while (got.len() as u32) < n {
        match r.recv_stream().await {
            Some(StreamItem::Frame(f)) => got.push(u32::from_le_bytes(f[..4].try_into().unwrap())),
            Some(StreamItem::Gap(g)) => panic!(
                "a reader that was never demoted was told it lost {} frames after {} frames",
                g.missed,
                got.len()
            ),
            None => panic!("the lane ended after {} frames", got.len()),
        }
    }
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_writer_waits_for_its_slowest_live_reader_and_resumes_when_it_reads() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let r = attach(&w);
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16))
            .expect("32 frames fit the lane");
    }
    assert_eq!(
        w.try_send_stream(&frame(32, 16)),
        Err(StreamRefusal::Full),
        "the 33rd frame has no slot while the one reader has the oldest 32 unread: it must wait \
         for the reader, not overwrite what it has not read"
    );
    assert!(!w.stream_room());
    let sender = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.send_stream(&frame(99, 16)).await })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !sender.is_finished(),
        "send_stream took a frame the full lane has no room for: it must wait"
    );
    assert_eq!(number(r.recv_stream().await), 0);
    tokio::time::timeout(Duration::from_secs(2), sender)
        .await
        .expect("the sender resumes once the reader reads a frame")
        .unwrap()
        .unwrap();
    // Everything the reader was owed, in order, nothing lost: 1..31, then the waiting frame.
    let rest = read_numbers(&r, 32).await;
    assert_eq!(rest, (1..32).chain([99]).collect::<Vec<u32>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_reader_sees_every_stream_frame_in_order() {
    const FRAMES: u32 = 1_500;
    let w = Arc::new(BroadcastWriter::create(8, 64, 8).unwrap());
    let readers: Vec<_> = (0..3).map(|_| attach(&w)).collect();
    let tasks: Vec<_> = readers
        .into_iter()
        .map(|r| tokio::spawn(async move { read_numbers(&r, FRAMES).await }))
        .collect();
    for i in 0..FRAMES {
        // Sizes from a header to a full frame, so slots are reused with frames of every length.
        let len = match i % 7 {
            0 => 4,
            1 => 1_000,
            2 => STREAM_FRAME_MAX,
            _ => 100 + (i as usize % 300),
        };
        w.send_stream(&frame(i, len)).await.unwrap();
    }
    for t in tasks {
        let got = t.await.unwrap();
        assert_eq!(got, (0..FRAMES).collect::<Vec<u32>>());
    }
    assert_eq!(w.readers_demoted(), 0);
}

/// The bound, on the clock the writer runs by (paused: the one reader does nothing, so nothing but the
/// writer's own wait is on the runtime): a reader that reads nothing holds the writer 2 s (below the
/// receivers' 3 s silence bound, asserted in `ndn-ring-host`), and then it is demoted and the writer
/// never waits for it again.
#[tokio::test(start_paused = true)]
async fn a_stopped_reader_is_demoted_after_the_bound() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let stopped = attach(&w);
    let start = tokio::time::Instant::now();
    // 32 frames fill the lane for the stopped reader; the 33rd is held until it is demoted.
    for i in 0..33u32 {
        w.send_stream(&frame(i, 32)).await.unwrap();
    }
    let held = start.elapsed();
    assert!(
        held >= secs(2) && held < secs(2) + Duration::from_millis(600),
        "the writer was held {held:?} by a reader that read nothing: the bound is 2 s (the hold \
         clock plus at most one 250 ms look)"
    );
    assert_eq!(w.readers_demoted(), 1);
    assert_eq!(w.demoted_readers(), 1);
    // No further wait for the demoted reader, however many frames.
    let before = tokio::time::Instant::now();
    for i in 33..1_000u32 {
        w.send_stream(&frame(i, 32)).await.unwrap();
    }
    assert_eq!(
        before.elapsed(),
        Duration::ZERO,
        "frames after the demotion waited for a reader that is demoted"
    );
    drop(stopped);
}

/// Clocks short enough to wait for in real time, with every proportion of §3.5 kept.
fn quick() -> RingTiming {
    RingTiming {
        hold_max: Duration::from_millis(200),
        penalty_base: Duration::from_millis(1_500),
        penalty_max: secs(3_600),
        hold_fresh: RING_HOLD_FRESH,
    }
}

/// The others flow: one reader that stops costs the readers that read one bound, once, and then
/// every frame reaches them in order at the speed they read.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_stalled_reader_costs_the_others_one_bound_and_then_they_flow() {
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, quick()).unwrap());
    let live = Arc::new(attach(&w));
    let stopped = attach(&w);
    let reading = {
        let live = Arc::clone(&live);
        tokio::spawn(async move { read_numbers(&live, 1_000).await })
    };
    let start = std::time::Instant::now();
    for i in 0..33u32 {
        w.send_stream(&frame(i, 32)).await.unwrap();
    }
    let held = start.elapsed();
    assert!(
        held >= Duration::from_millis(200) && held < Duration::from_millis(1_500),
        "held {held:?} by a reader that read nothing: the bound was 200 ms here"
    );
    assert_eq!(w.readers_demoted(), 1);
    let flow = std::time::Instant::now();
    for i in 33..1_000u32 {
        w.send_stream(&frame(i, 32)).await.unwrap();
    }
    assert!(
        flow.elapsed() < Duration::from_millis(1_500),
        "967 frames after the demotion took {:?}: the writer waited for a reader that is demoted",
        flow.elapsed()
    );
    assert_eq!(reading.await.unwrap(), (0..1_000).collect::<Vec<u32>>());
    assert_eq!(
        w.readers_demoted(),
        1,
        "the reader that reads is never demoted"
    );
    drop(stopped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_demoted_reader_is_told_a_gap_and_is_readmitted_when_caught_up() {
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, quick()).unwrap());
    let live = Arc::new(attach(&w));
    let slow = attach(&w);
    let reading = {
        let live = Arc::clone(&live);
        tokio::spawn(async move { read_numbers(&live, 140).await })
    };
    for i in 0..140u32 {
        w.send_stream(&frame(i, 32)).await.unwrap();
    }
    reading.await.unwrap();
    assert_eq!(
        w.demoted_readers(),
        1,
        "the reader that read nothing was demoted"
    );

    // Told: the oldest frame the lane still holds is 108 (tail 140, 32 slots); it lost 0..108.
    match slow.recv_stream().await {
        Some(StreamItem::Gap(g)) => {
            assert_eq!(g.missed, 108, "frames lost to the writer going round");
            assert!(
                g.demoted_for.is_some(),
                "the gap says it was demoted, and for how long: {g:?}"
            );
        }
        other => panic!("a demoted reader that was lapped must be told a gap first, got {other:?}"),
    }
    assert_eq!(slow.stream_missed(), 108);
    assert_eq!(
        read_numbers(&slow, 32).await,
        (108..140).collect::<Vec<u32>>()
    );

    // Caught up, but its penalty has not passed: still demoted, and it holds nobody.
    w.watchdog_tick();
    assert_eq!(
        w.demoted_readers(),
        1,
        "re-admitted before its penalty passed"
    );
    for i in 140..170u32 {
        w.try_send_stream(&frame(i, 32))
            .expect("a demoted reader holds nobody");
        let _ = live.try_recv_stream();
    }
    // It reads on and catches up (the writer went round it again: it is told).
    while slow.try_recv_stream().is_some() {}
    // Penalty passed and caught up: the next watchdog look re-admits it.
    tokio::time::sleep(Duration::from_millis(1_700)).await;
    w.watchdog_tick();
    assert_eq!(
        w.demoted_readers(),
        0,
        "a reader within 16 frames of the tail after its penalty is re-admitted"
    );
    assert!(slow.demoted_for().is_none());
    // Proof it holds the writer again: it reads nothing and the lane fills against it.
    for i in 0..32u32 {
        w.try_send_stream(&frame(1_000 + i, 32)).unwrap();
        let _ = live.try_recv_stream();
    }
    assert_eq!(
        w.try_send_stream(&frame(2_000, 32)),
        Err(StreamRefusal::Full)
    );
}

/// The penalty of a reader process doubles with each repeat (60 s, 120 s ... 1 h), and starts again
/// at 60 s once an hour has passed since its last penalty ended; one process's record is not
/// another's, and the table is bounded.
#[test]
fn the_penalty_doubles_per_repeat_to_an_hour_and_resets_after_an_hour_clean() {
    let t = RingTiming::default();
    let mut h = PenaltyHistory::default();
    let mut now = Instant::now();
    for want in [60, 120, 240, 480, 960, 1_920, 3_600, 3_600] {
        let p = h.next(Some(7), now, &t);
        assert_eq!(p, secs(want));
        now += p; // it offends again the moment its penalty ends
    }
    assert_eq!(
        h.next(Some(8), now, &t),
        secs(60),
        "another process starts at the base"
    );
    now += secs(3_600) + secs(1);
    assert_eq!(
        h.next(Some(7), now, &t),
        secs(60),
        "an hour clean after the last penalty ended: the record is gone"
    );
    for pid in 0..3_000 {
        h.next(Some(10_000 + pid), now, &t);
    }
    assert!(h.len() <= 1_024, "{} records", h.len());
}

#[tokio::test(start_paused = true)]
async fn the_relay_slots_declared_hold_is_not_a_stall_and_a_stale_hold_is() {
    // The hold stamps are monotonic nanoseconds of the machine, which a paused tokio clock does not
    // move: a hold is stale after 150 ms of real time here.
    let timing = RingTiming {
        hold_fresh: Duration::from_millis(150),
        ..RingTiming::default()
    };
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, timing).unwrap());
    let relay = attach_as(&w, RingRole::Relay);
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    relay.declare_hold();
    let sender = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.send_stream(&frame(32, 16)).await })
    };
    // 15 s of the writer's clock pass, past `hold_max` (2 s): a declared wait extends the bound to
    // `RING_HOLD_DECLARED_FACTOR` times it (20 s), it does not remove the bound.
    tokio::time::sleep(secs(15)).await;
    assert_eq!(
        w.readers_demoted(),
        0,
        "a relay that declared a fresh wait (its sinks are full) was demoted before the declared bound"
    );
    assert!(!sender.is_finished());

    // The declaration goes stale (the forwarder is stuck and does not refresh it): the extension
    // is gone and the cumulative blocked time is already past the plain bound.
    std::thread::sleep(Duration::from_millis(250));
    tokio::time::sleep(secs(1)).await;
    assert_eq!(
        w.readers_demoted(),
        1,
        "a stale hold must not exempt the relay: a stuck forwarder is demoted like any reader"
    );
    tokio::time::timeout(secs(1), sender)
        .await
        .expect("the writer resumes once the stuck relay is demoted")
        .unwrap()
        .unwrap();

    // An audience reader's declaration is not honoured: only the relay slot's.
    let w2 = Arc::new(BroadcastWriter::create_with(8, 64, 4, timing).unwrap());
    let audience = attach(&w2);
    for i in 0..32u32 {
        w2.try_send_stream(&frame(i, 16)).unwrap();
    }
    audience.declare_hold();
    let sender = {
        let w2 = Arc::clone(&w2);
        tokio::spawn(async move { w2.send_stream(&frame(32, 16)).await })
    };
    tokio::time::sleep(secs(11)).await;
    assert_eq!(
        w2.readers_demoted(),
        1,
        "an audience reader cannot pace the writer by declaring a hold"
    );
    sender.await.unwrap().unwrap();
}

/// The relay's fresh declaration is the writer's absolute cap, not a licence: a relay that keeps its
/// hold fresh and never moves its cursor is demoted at `RING_HOLD_DECLARED_FACTOR` times the bound
/// (20 s; here on the paused clock; the stamps are the machine's real time, which does not move, so
/// the hold stays fresh throughout).
#[tokio::test(start_paused = true)]
async fn a_fresh_declared_hold_is_demoted_at_the_declared_cap() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let relay = attach_as(&w, RingRole::Relay);
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    relay.declare_hold();
    let sender = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.send_stream(&frame(32, 16)).await })
    };
    tokio::time::sleep(secs(19)).await;
    assert_eq!(w.readers_demoted(), 0, "demoted before the declared cap");
    tokio::time::sleep(secs(2)).await;
    assert_eq!(
        w.readers_demoted(),
        1,
        "a relay with a fresh declared hold and a cursor that never moves must be demoted at the \
         declared cap (20 s), not wait for ever"
    );
    sender.await.unwrap().unwrap();
}

/// Clocks with the §3.5 proportions around a 400 ms bound.
fn bound_400() -> RingTiming {
    RingTiming {
        hold_max: Duration::from_millis(400),
        ..quick()
    }
}

/// Keep a sender busy on a full lane, one frame at a time, until told to stop.
fn keep_sending(
    w: &Arc<BroadcastWriter>,
    stop: &Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    let (w, stop) = (Arc::clone(w), Arc::clone(stop));
    tokio::spawn(async move {
        let mut i = 1_000u32;
        while !stop.load(Ordering::Relaxed) {
            w.send_stream(&frame(i, 16)).await.unwrap();
            i += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
}

/// A relay that stamps `hold = 1, hold_at = u64::MAX` declares a wait that never goes stale if a
/// stamp in the future is read as fresh: the stamp is not honoured, and a relay that never moves its
/// cursor is demoted at the plain bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_relay_hold_stamped_in_the_future_is_not_a_hold() {
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, bound_400()).unwrap());
    let relay = attach_as(&w, RingRole::Relay);
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    relay
        .entry32(stream_lane::BCAST_OFF_HOLD)
        .store(1, Ordering::Release);
    relay
        .entry64(stream_lane::BCAST_OFF_HOLD_AT)
        .store(u64::MAX, Ordering::Release);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sender = keep_sending(&w, &stop);
    // Twice the bound plus the writer's 250 ms looks.
    tokio::time::sleep(Duration::from_millis(2 * 400 + 750)).await;
    stop.store(true, Ordering::Relaxed);
    assert_eq!(
        w.demoted_readers(),
        1,
        "a relay that stamped hold_at = u64::MAX and never moves its cursor holds the writer for \
         ever: a hold stamped in the future must not count"
    );
    sender.await.unwrap();
}

/// An honest fresh hold (refreshed every 100 ms) with a cursor that never moves: not demoted at the
/// plain bound (the declaration extends it), demoted at the declared cap (`RING_HOLD_DECLARED_FACTOR`
/// times the bound: 80 ms and 800 ms here).
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_relay_with_a_fresh_hold_and_no_progress_is_demoted_at_the_declared_cap_not_never() {
    let timing = RingTiming {
        hold_max: Duration::from_millis(80),
        ..bound_400()
    };
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, timing).unwrap());
    let relay = Arc::new(attach_as(&w, RingRole::Relay));
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let refresher = {
        let (relay, stop) = (Arc::clone(&relay), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                relay.declare_hold();
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };
    let sender = keep_sending(&w, &stop);
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert_eq!(
        w.demoted_readers(),
        0,
        "demoted at the plain bound (80 ms) although its fresh hold extends it to the declared cap"
    );
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    stop.store(true, Ordering::Relaxed);
    assert_eq!(
        w.demoted_readers(),
        1,
        "a relay that refreshes its hold but never moves its cursor must be demoted at the declared \
         cap (800 ms), not held for ever"
    );
    sender.await.unwrap();
    refresher.join().unwrap();
}

/// A reader that stores `cursor + 1` every half bound to look alive holds the writer to one frame
/// per half bound: with the cumulative account it is demoted within a few moves, and the others
/// are no longer held.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reader_that_moves_its_cursor_a_frame_at_a_time_is_still_demoted() {
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, bound_400()).unwrap());
    let slow = attach(&w);
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sender = keep_sending(&w, &stop);
    let start = std::time::Instant::now();
    let mut n = 0u64;
    while start.elapsed() < Duration::from_millis(5 * 400) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        n += 1;
        slow.set_cursor(n);
    }
    stop.store(true, Ordering::Relaxed);
    assert_eq!(
        w.readers_demoted(),
        1,
        "a reader that moves its cursor by one every half bound held the writer to 5 frames/s for \
         {:?} and was never demoted: the stall clock must not be reset by a cursor store",
        start.elapsed()
    );
    sender.await.unwrap();
}

/// A reader that reads every frame as it comes, against a sender that never stops, is the lane's
/// normal case: however long it runs, it is never demoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reader_that_keeps_up_with_a_fast_sender_is_never_demoted() {
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, bound_400()).unwrap());
    let r = Arc::new(attach(&w));
    let reading = {
        let r = Arc::clone(&r);
        tokio::spawn(async move {
            let mut next = 0u32;
            while let Some(item) = r.recv_stream().await {
                match item {
                    StreamItem::Frame(f) => {
                        assert_eq!(u32::from_le_bytes(f[..4].try_into().unwrap()), next);
                        next += 1;
                    }
                    StreamItem::Gap(g) => {
                        panic!("told it lost {} frames at frame {next}", g.missed)
                    }
                }
            }
            next
        })
    };
    let start = std::time::Instant::now();
    let mut sent = 0u32;
    while start.elapsed() < Duration::from_millis(1_500) {
        w.send_stream(&frame(sent, 16)).await.unwrap();
        sent += 1;
    }
    w.close_stream();
    assert_eq!(
        reading.await.unwrap(),
        sent,
        "every frame arrives, in order"
    );
    assert_eq!(
        w.readers_demoted(),
        0,
        "a reader that read every frame promptly for 1.5 s (3.75 bounds) was demoted"
    );
}

/// A reader that reads 32 frames every quarter bound, against a sender that never stops, takes
/// the lane's worth in each burst: it is slow, not stalled, and is not demoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reader_that_reads_in_bursts_of_a_lane_every_quarter_bound_is_not_demoted() {
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, bound_400()).unwrap());
    let r = Arc::new(attach(&w));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sender = {
        let (w, stop) = (Arc::clone(&w), Arc::clone(&stop));
        tokio::spawn(async move {
            let mut i = 0u32;
            while !stop.load(Ordering::Relaxed) {
                w.send_stream(&frame(i, 16)).await.unwrap();
                i += 1;
            }
        })
    };
    let start = std::time::Instant::now();
    let mut next = 0u32;
    while start.elapsed() < Duration::from_millis(5 * 400) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..32 {
            match r.try_recv_stream() {
                Some(StreamItem::Frame(f)) => {
                    assert_eq!(u32::from_le_bytes(f[..4].try_into().unwrap()), next);
                    next += 1;
                }
                other => panic!("expected frame {next}, got {other:?}"),
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    // Let the sender out of its last wait.
    while !sender.is_finished() {
        let _ = r.try_recv_stream();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    sender.await.unwrap();
    assert_eq!(
        w.readers_demoted(),
        0,
        "a reader that read a lane's worth every quarter bound was demoted"
    );
}

/// A reader that wrote the room eventfd to its ceiling makes every later room write fail with
/// `EAGAIN`: no edge, so the honest readers' advances would not wake the writer, which would go
/// at its 250 ms backstop. The writer drains the counter before it waits, so the advances wake it.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_saturated_room_eventfd_does_not_slow_the_writer_to_its_backstop() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let fds = w.register_consumer_as(RingRole::Audience, None).unwrap();
    let attacker = fds.room.try_clone().unwrap();
    let r = BroadcastReader::from_fds(fds).unwrap();
    let ceiling = (u64::MAX - 1).to_ne_bytes();
    let wrote = unsafe {
        libc::write(
            std::os::unix::io::AsRawFd::as_raw_fd(&attacker),
            ceiling.as_ptr().cast(),
            8,
        )
    };
    assert_eq!(wrote, 8, "the eventfd takes u64::MAX - 1");
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    let sender = {
        let w = Arc::clone(&w);
        tokio::spawn(async move {
            for i in 32..64u32 {
                w.send_stream(&frame(i, 16)).await.unwrap();
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let t = std::time::Instant::now();
    for i in 0..32u32 {
        assert_eq!(number(r.try_recv_stream()), i);
    }
    tokio::time::timeout(Duration::from_secs(2), sender)
        .await
        .expect("the writer resumes")
        .unwrap();
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "32 sends after the reader drained the lane took {:?}: a saturated room eventfd left the \
         writer waiting for its 250 ms backstop",
        t.elapsed()
    );
}

/// The seqlock under stress: a writer rewrites the lane at full speed with frames of one repeated
/// byte, and a reader that is lapped and demoted again and again (short clocks) copies slots the
/// writer is rewriting. Every frame it is handed is whole and in order. On x86 a torn copy
/// cannot be shown by the old code (TSO hides the reordering): the fences make the property hold on
/// weakly ordered CPUs by construction, and this test is the guard against a regression of the
/// seqlock's re-check. The run ends when the reader has checked `FRAMES` frames, never after a
/// wall-clock time: how many frames a lapped reader gets through in a second depends on the
/// machine's load, not on the seqlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reader_is_never_handed_a_torn_frame_while_the_writer_rewrites_the_lane() {
    let timing = RingTiming {
        hold_max: Duration::from_millis(2),
        penalty_base: Duration::from_millis(1),
        penalty_max: Duration::from_millis(4),
        hold_fresh: RING_HOLD_FRESH,
    };
    let w = Arc::new(BroadcastWriter::create_with(8, 64, 4, timing).unwrap());
    let r = Arc::new(attach(&w));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    const LEN: usize = 4096;
    const FRAMES: u64 = 2_000;
    let writer = {
        let (w, stop) = (Arc::clone(&w), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut n = 0u64;
            let mut buf = vec![0u8; LEN];
            while !stop.load(Ordering::Relaxed) {
                buf[..8].copy_from_slice(&n.to_le_bytes());
                buf[8..].fill(n as u8);
                match w.try_send_stream(&buf) {
                    Ok(()) => n += 1,
                    Err(_) => std::hint::spin_loop(),
                }
            }
            n
        })
    };
    let reader = {
        let r = Arc::clone(&r);
        std::thread::spawn(move || {
            let (mut frames, mut gaps, mut last) = (0u64, 0u64, None::<u64>);
            while frames < FRAMES {
                match r.try_recv_stream() {
                    Some(StreamItem::Frame(f)) => {
                        assert_eq!(f.len(), LEN, "a frame of the wrong length: torn");
                        let n = u64::from_le_bytes(f[..8].try_into().unwrap());
                        assert!(
                            f[8..].iter().all(|&b| b == n as u8),
                            "frame {n} is not one repeated byte: a torn copy was handed out"
                        );
                        assert!(
                            last.is_none_or(|l| n > l),
                            "frame {n} after {last:?}: out of order"
                        );
                        last = Some(n);
                        frames += 1;
                        if frames % 64 == 0 {
                            std::thread::yield_now();
                        }
                    }
                    Some(StreamItem::Gap(_)) => gaps += 1,
                    None => std::hint::spin_loop(),
                }
            }
            (frames, gaps)
        })
    };
    let (frames, gaps) = reader.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    let written = writer.join().unwrap();
    eprintln!("seqlock stress: {written} frames written, {frames} read, {gaps} gaps");
}

/// A cursor ahead of the ring is clamped to the tail: it tells the writer its owner has read
/// everything, so the writer does not wait for it and its owner loses its own frames, and no
/// other reader loses or waits for anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cursor_that_lies_forward_costs_only_its_owner_frames() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let honest = Arc::new(attach(&w));
    let liar = attach(&w);
    liar.set_cursor(u64::MAX);
    let reading = {
        let honest = Arc::clone(&honest);
        tokio::spawn(async move { read_numbers(&honest, 200).await })
    };
    for i in 0..200u32 {
        tokio::time::timeout(Duration::from_secs(5), w.send_stream(&frame(i, 16)))
            .await
            .expect("the writer must not wait for a cursor that is ahead of the ring")
            .unwrap();
    }
    assert_eq!(reading.await.unwrap(), (0..200).collect::<Vec<u32>>());
    assert_eq!(w.readers_demoted(), 0, "the liar is not even demoted");
    // The liar lost its own frames, and is told: the lane went round it.
    assert!(matches!(
        liar.recv_stream().await,
        Some(StreamItem::Gap(g)) if g.missed > 100
    ));
}

/// A cursor behind where the reader was, or behind what the lane has gone past, cannot be
/// honest: it is demoted at once and not obeyed, so it cannot hold the writer for a whole bound.
#[tokio::test(start_paused = true)]
async fn a_cursor_that_lies_low_is_demoted_not_obeyed() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let honest = Arc::new(attach(&w));
    let liar = attach(&w);
    for i in 0..10u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    for _ in 0..10 {
        honest.try_recv_stream().unwrap();
        liar.try_recv_stream().unwrap();
    }
    w.watchdog_tick(); // the writer sees both at 10
    assert_eq!(w.demoted_readers(), 0);
    liar.set_cursor(2);
    w.watchdog_tick();
    assert_eq!(
        w.demoted_readers(),
        1,
        "a cursor that went back from 10 to 2 must be demoted, not obeyed"
    );
    // The writer does not wait for it: the lane fills only against the honest reader, which reads.
    for i in 10..300u32 {
        tokio::time::timeout(secs(1), w.send_stream(&frame(i, 16)))
            .await
            .expect("a demoted liar holds the writer")
            .unwrap();
        honest.try_recv_stream().unwrap();
    }
    // A cursor that is behind the whole lane is the same lie, however it came.
    let w2 = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let reader = attach(&w2);
    let helper = attach(&w2);
    for i in 0..20u32 {
        w2.try_send_stream(&frame(i, 16)).unwrap();
        reader.try_recv_stream().unwrap();
        helper.try_recv_stream().unwrap();
    }
    w2.watchdog_tick(); // the writer sees both at 20 (it looks at the readers once per run of frames)
    reader.set_cursor(0);
    w2.watchdog_tick();
    assert_eq!(
        w2.demoted_readers(),
        1,
        "a cursor that went from 20 back to 0 is a lie"
    );
}

/// The writer's room wake costs nothing while it does not wait: a reader writes the room eventfd
/// only for the frame it consumed while the writer was waiting for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_room_wake_is_one_write_when_the_writer_waits_and_none_when_it_does_not() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let r = Arc::new(attach(&w));
    for i in 0..10u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    for _ in 0..10 {
        r.try_recv_stream().unwrap();
    }
    assert_eq!(
        r.room_writes(),
        0,
        "the writer was not waiting: reading frames must cost no write(2)"
    );
    // Fill the lane against the reader and let the writer wait.
    for i in 10..42u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    let sender = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.send_stream(&frame(42, 16)).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!sender.is_finished());
    assert_eq!(number(r.recv_stream().await), 10);
    tokio::time::timeout(Duration::from_secs(2), sender)
        .await
        .expect("the room wake reaches the writer")
        .unwrap()
        .unwrap();
    assert_eq!(
        r.room_writes(),
        1,
        "one frame consumed while the writer waited for this reader is one write(2) to the room \
         eventfd"
    );
    // Reading on, with the writer no longer waiting: no more writes.
    for _ in 0..32 {
        r.try_recv_stream().unwrap();
    }
    assert_eq!(r.room_writes(), 1);
}

/// A reader holds the room eventfd and can write it: spurious edges for the writer's wait. The
/// writer stops waiting on the edge after 64 empty wakes in 10 ms and polls on a 1 ms timer for
/// 100 ms (§3.4, the guard of §3.3): a flood is bounded, and the frame it waited for still goes
/// the moment a reader makes room.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reader_that_writes_the_room_eventfd_makes_the_waiting_writer_poll_at_one_ms_and_no_more()
{
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let r = attach(&w);
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    let sender = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.send_stream(&frame(32, 16)).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&w.room);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let attacker = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let one = 1u64.to_ne_bytes();
            while !stop.load(Ordering::Relaxed) {
                unsafe { libc::write(fd, one.as_ptr().cast(), 8) };
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();
    let spurious = w.room_spurious_wakes();
    assert!(
        (64..=700).contains(&spurious),
        "a flood of writes to the room eventfd must trip the guard: {spurious} empty wakes in 0.5 s, \
         expected 64 to 700 (and not one per write)"
    );
    assert!(
        !sender.is_finished(),
        "the lane is still full: the flood made no room"
    );
    // A reader makes room: the waiting frame goes at once, in the poll window or not.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = std::time::Instant::now();
    assert_eq!(number(r.recv_stream().await), 0);
    tokio::time::timeout(Duration::from_secs(2), sender)
        .await
        .expect("the writer resumes once a reader makes room")
        .unwrap()
        .unwrap();
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "the writer took {:?} to resume after a flood",
        t.elapsed()
    );
}

/// With no reader there is nobody to wait for, and a reader that left stops holding the writer at
/// once (its liveness pipe closed), not after a bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_writer_with_no_live_reader_never_waits() {
    let w = Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    for i in 0..100u32 {
        tokio::time::timeout(Duration::from_secs(1), w.send_stream(&frame(i, 16)))
            .await
            .expect("a lane with no reader never waits")
            .unwrap();
    }
    let r = attach(&w);
    for i in 0..32u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    assert_eq!(w.try_send_stream(&frame(32, 16)), Err(StreamRefusal::Full));
    drop(r);
    tokio::time::timeout(Duration::from_secs(2), w.send_stream(&frame(32, 16)))
        .await
        .expect("a reader that left holds nobody: its place is freed, not waited for")
        .unwrap();
    assert_eq!(w.consumer_count(), 0);
}

/// A slot the writer left mid-write is never read as a frame: the reader polls for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slot_mid_write_is_not_read() {
    let w = BroadcastWriter::create(8, 64, 2).unwrap();
    let r = Arc::new(attach(&w));
    unsafe {
        AtomicU64::from_ptr(w.stream.as_ptr().add(stream_lane::S_HEADER) as *mut u64)
            .store(BCAST_WRITING, Ordering::Release);
    }
    w.s_tail().store(1, Ordering::Release);
    assert_eq!(
        r.try_recv_stream(),
        None,
        "a half-written slot is not a frame"
    );
    assert!(r.stuck_slots() >= 1);
    let reading = {
        let r = Arc::clone(&r);
        tokio::spawn(async move { r.recv_stream().await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!reading.is_finished());
    assert!(
        r.timer_looks() >= 50 && r.timer_looks() <= 250,
        "polled on the 1 ms timer, not spun and not parked: {} looks in 0.2 s",
        r.timer_looks()
    );
    unsafe {
        let slot = w.stream.as_ptr().add(stream_lane::S_HEADER);
        (slot.add(8) as *mut u32).write_unaligned(4);
        std::ptr::copy_nonoverlapping(7u32.to_le_bytes().as_ptr(), slot.add(BCAST_SLOT_HDR), 4);
        AtomicU64::from_ptr(slot as *mut u64).store(0, Ordering::Release);
    }
    let item = tokio::time::timeout(Duration::from_secs(2), reading)
        .await
        .expect("the frame once the slot is whole")
        .unwrap();
    assert_eq!(number(item), 7);
}

/// What a reader registered is owed starts at the registration, not at the moment it builds its
/// end: the welcome the sender writes after the attach (§4.3) is never missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_sees_every_stream_frame_published_after_its_registration() {
    let w = BroadcastWriter::create(8, 64, 2).unwrap();
    w.try_send_stream(&frame(1, 16)).unwrap(); // before: not its
    assert_eq!(w.attaches(), 0);
    let fds = w.register_consumer().unwrap();
    assert_eq!(
        w.attaches(),
        1,
        "the attach is counted when the place is made"
    );
    for i in 2..7u32 {
        w.try_send_stream(&frame(i, 16)).unwrap(); // after the registration, before it builds
    }
    let r = BroadcastReader::from_fds(fds).unwrap();
    assert_eq!(read_numbers(&r, 5).await, vec![2, 3, 4, 5, 6]);
}

/// A writer that ends closes the lane: the reader reads what is left and then the lane ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_drains_the_stream_lane_when_the_writer_closes_it() {
    let w = BroadcastWriter::create(8, 64, 2).unwrap();
    let r = attach(&w);
    for i in 0..5u32 {
        w.try_send_stream(&frame(i, 16)).unwrap();
    }
    drop(w);
    assert_eq!(read_numbers(&r, 5).await, vec![0, 1, 2, 3, 4]);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), r.recv_stream())
            .await
            .expect("the lane ends"),
        None
    );
}
