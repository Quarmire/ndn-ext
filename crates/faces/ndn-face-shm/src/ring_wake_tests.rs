//! The wake of the broadcast ring (SHAPES-RING §3.1–§3.3, stage 1): one eventfd per ring that no
//! reader ever reads, a `parked_at` word in each reader's page, at most one `write(2)` per wave of
//! parkings, a batch that stores the tail once, and the guards against a hostile writer of the
//! eventfd and a slot the writer left half written. A child module of [`spsc`](super): it reaches
//! the ring's private words.

use super::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
/// An eventfd as the ring makes it: non-blocking, close-on-exec, counter zero.
fn eventfd() -> OwnedFd {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    assert!(fd >= 0, "eventfd: {}", std::io::Error::last_os_error());
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn efd_write(fd: &OwnedFd) {
    let one = 1u64.to_ne_bytes();
    let n = unsafe { libc::write(fd.as_raw_fd(), one.as_ptr().cast(), 8) };
    assert_eq!(n, 8, "eventfd write: {}", std::io::Error::last_os_error());
}

/// The design's one inference (SHAPES-RING §14): a counter nobody reads still gives **every epoll
/// that watches it one edge per `write`**, so one write wakes every parked reader of the ring.
/// Raw `epoll` with `EPOLLET`, two epoll sets on two descriptors of one eventfd (what `SCM_RIGHTS`
/// gives two readers), the counter never read.
#[test]
fn a_never_read_eventfd_gives_every_watching_epoll_one_edge_per_write() {
    let efd = eventfd();
    let mut watchers = Vec::new();
    for _ in 0..2 {
        let own = unsafe { libc::dup(efd.as_raw_fd()) };
        assert!(own >= 0);
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep >= 0);
        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLET) as u32,
            u64: 7,
        };
        assert_eq!(
            unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, own, &mut ev) },
            0
        );
        watchers.push((ep, own));
    }
    for round in 0..200 {
        efd_write(&efd);
        for (i, (ep, _)) in watchers.iter().enumerate() {
            let mut out = [libc::epoll_event { events: 0, u64: 0 }; 2];
            let n = unsafe { libc::epoll_wait(*ep, out.as_mut_ptr(), 2, 0) };
            assert_eq!(
                n, 1,
                "write {round}: epoll {i} saw no edge for a write to an eventfd it watches \
                 (the counter was never read): the one-eventfd-per-ring wake does not hold; use \
                 the fallback, one eventfd per reader"
            );
        }
    }
    for (ep, own) in watchers {
        unsafe {
            libc::close(ep);
            libc::close(own);
        }
    }
}

/// The same through tokio's `AsyncFd` (readable interest, `clear_ready` after each wake, the
/// counter never read): four readers on four runtimes of their own (four epoll sets), the writer
/// writes once per round after all four have parked. Every reader is woken by every write.
#[test]
fn a_never_read_eventfd_wakes_every_async_fd_reader_for_every_write() {
    const READERS: usize = 4;
    const ROUNDS: usize = 300;
    let efd = eventfd();
    let seen: Vec<Arc<AtomicUsize>> = (0..READERS)
        .map(|_| Arc::new(AtomicUsize::new(0)))
        .collect();
    let parked: Vec<Arc<AtomicUsize>> = (0..READERS)
        .map(|_| Arc::new(AtomicUsize::new(0)))
        .collect();
    let mut threads = Vec::new();
    for i in 0..READERS {
        let own = unsafe { OwnedFd::from_raw_fd(libc::dup(efd.as_raw_fd())) };
        let (seen, parked) = (Arc::clone(&seen[i]), Arc::clone(&parked[i]));
        threads.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let fd =
                    tokio::io::unix::AsyncFd::with_interest(own, tokio::io::Interest::READABLE)
                        .unwrap();
                for _ in 0..ROUNDS {
                    parked.fetch_add(1, Ordering::SeqCst);
                    let mut g = fd.readable().await.unwrap();
                    g.clear_ready();
                    seen.fetch_add(1, Ordering::SeqCst);
                }
            });
        }));
    }
    for round in 1..=ROUNDS {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        // Every reader is back at its await (it counted this round's park) before the write.
        while parked.iter().any(|p| p.load(Ordering::SeqCst) < round) {
            assert!(std::time::Instant::now() < deadline, "readers never parked");
            std::thread::yield_now();
        }
        // Give each a moment to be inside `readable()`: the write must not need it to be.
        efd_write(&efd);
        while seen.iter().any(|s| s.load(Ordering::SeqCst) < round) {
            assert!(
                std::time::Instant::now() < deadline,
                "round {round}: a reader was not woken by a write to the never-read eventfd \
                 (seen {:?}): AsyncFd's edge-triggered readiness does not give one wake per \
                 write; use the fallback, one eventfd per reader",
                seen.iter()
                    .map(|s| s.load(Ordering::SeqCst))
                    .collect::<Vec<_>>()
            );
            std::thread::yield_now();
        }
    }
    for t in threads {
        t.join().unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// The ring's own wake.
// ---------------------------------------------------------------------------------------------

/// A reader of `w`, as the handoff makes one.
fn attach(w: &BroadcastWriter) -> BroadcastReader {
    BroadcastReader::from_fds(w.register_consumer().unwrap()).unwrap()
}

/// Let a current-thread runtime run the other tasks until `cond` holds (bounded).
async fn until(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..100_000 {
        if cond() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("{what}: the condition never held");
}

/// The fd a writer's frames are announced on: the one a flood of spurious wakes is written to.
fn wake_fd(w: &BroadcastWriter) -> std::os::fd::RawFd {
    w.wake.as_raw_fd()
}

/// **The measured defect (§1, `channel.md` §13.12 item 19b):** the writer made one `write(2)` to
/// the pipe of every parked reader on every frame, so four readers cost it four syscalls a frame.
/// A wave of parkings is now one write, whatever the frames it covers.
#[tokio::test(flavor = "current_thread")]
async fn four_readers_cost_the_writer_at_most_one_write_per_wave() {
    let w = BroadcastWriter::create(256, 128, 8).unwrap();
    let got: Vec<Arc<AtomicUsize>> = (0..4).map(|_| Arc::new(AtomicUsize::new(0))).collect();
    let mut tasks = Vec::new();
    for g in &got {
        let r = attach(&w);
        let g = Arc::clone(g);
        tasks.push(tokio::spawn(async move {
            while r.recv().await.is_some() {
                g.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    until("four readers park", || w.parked_readers() == 4).await;

    // First wave: the readers cannot run (one thread) while the writer publishes, so all four stay
    // parked for all fifty frames.
    let before = w.wakes();
    for i in 0..50u32 {
        assert!(w.publish(&i.to_le_bytes()));
    }
    let wave = w.wakes() - before;
    assert!(
        wave <= 1,
        "fifty frames published while four readers were parked cost the writer {wave} write(2) \
         calls; a wave of parkings is one write, not one per parked reader per frame"
    );
    until("all four read the fifty and park again", || {
        got.iter().all(|g| g.load(Ordering::SeqCst) == 50) && w.parked_readers() == 4
    })
    .await;

    // Second wave: the same again, one more write in all.
    for i in 0..50u32 {
        assert!(w.publish(&i.to_le_bytes()));
    }
    let total = w.wakes() - before;
    assert!(
        total <= 2,
        "two waves of fifty frames cost {total} write(2) calls, expected at most 2"
    );
    for t in tasks {
        t.abort();
    }
}

/// The lost-wakeup race: a reader parks just as the writer publishes, in either order. The frame
/// must reach it without another publish to knock it loose (a frame the writer did not announce
/// would leave the reader parked for ever, which the timeout turns into a failure). `spin` is the
/// reader's spin: `None` the adaptive rule, `Some(looks)` a fixed count (0 parks at its first empty
/// look, the race at its sharpest).
async fn lost_wakeup_rounds(spin: Option<u32>) {
    const ROUNDS: u32 = 10_000;
    let w = Arc::new(BroadcastWriter::create(256, 64, 4).unwrap());
    let r = attach(&w);
    match spin {
        Some(looks) => r.set_spin(looks),
        None => r.set_adaptive_spin(),
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
    let reader = tokio::spawn(async move {
        while let Some(f) = r.recv().await {
            let _ = tx.send(u32::from_le_bytes(f.try_into().unwrap()));
        }
    });
    let mut noise = 0x9E37_79B9u32;
    for round in 0..ROUNDS {
        if round % 2 == 0 {
            // Published after the reader parked: it is asleep when the frame comes.
            for _ in 0..100_000 {
                if w.parked_readers() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        } else {
            // Published while the reader is on its way to park: a few hundred cycles of jitter
            // after its last frame, so the publish lands between its looks and its park.
            noise = noise.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            for _ in 0..(noise >> 24) {
                std::hint::spin_loop();
            }
        }
        assert!(w.publish(&round.to_le_bytes()));
        let got = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "round {round} ({}, spin {spin:?}): the frame was never announced: the reader \
                     stayed parked (a lost wakeup)",
                    if round % 2 == 0 {
                        "reader asleep"
                    } else {
                        "reader parking"
                    }
                )
            })
            .expect("reader alive");
        assert_eq!(got, round);
    }
    reader.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_reader_is_woken_by_a_frame_published_after_the_last_notify() {
    lost_wakeup_rounds(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_never_spins_loses_no_wakeup_either() {
    lost_wakeup_rounds(Some(0)).await;
}

/// A batch is up to 128 slots (half the lane), the tail stored once and one announce: a reader
/// never sees part of a batch, and never sees the batch lap itself.
#[tokio::test(flavor = "current_thread")]
async fn publish_batch_never_laps_itself_and_notifies_once() {
    let w = Arc::new(BroadcastWriter::create(256, 64, 4).unwrap());
    let r = Arc::new(attach(&w));
    let task = {
        let r = Arc::clone(&r);
        tokio::spawn(async move { r.recv().await })
    };
    until("the reader parks", || w.parked_readers() == 1).await;

    // A thread watches the tail while the batches go in: it must only ever see whole batches.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = {
        let (w, stop) = (Arc::clone(&w), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut seen = std::collections::BTreeSet::new();
            while !stop.load(Ordering::Relaxed) {
                seen.insert(w.published());
            }
            seen
        })
    };
    let frames: Vec<[u8; 8]> = (0..128u64).map(u64::to_le_bytes).collect();
    let refs: Vec<&[u8]> = frames.iter().map(|f| f.as_slice()).collect();
    let before = w.wakes();
    for _ in 0..20 {
        assert_eq!(w.publish_batch(&refs), 128);
    }
    stop.store(true, Ordering::Relaxed);
    let seen = watcher.join().unwrap();
    let torn: Vec<_> = seen.iter().filter(|t| *t % 128 != 0).collect();
    assert!(
        torn.is_empty(),
        "a reader could see the ring's tail at {torn:?}, inside a batch of 128: the tail must be \
         stored once, after the last slot of the batch"
    );
    assert!(
        w.wakes() - before <= 1,
        "twenty batches published while the one reader stayed parked cost {} write(2) calls",
        w.wakes() - before
    );
    task.abort();

    // The reader's view: 2,560 frames behind it on a lane of 256: lapped, never torn, and the
    // frames it does get are the newest in order.
    let mut last = None;
    while let Some(f) = r.try_recv() {
        let n = u64::from_le_bytes(f.try_into().unwrap());
        if let Some(prev) = last {
            assert!(
                n == (prev + 1) % 128,
                "frames out of order: {prev} then {n}"
            );
        }
        last = Some(n);
    }
    assert_eq!(
        r.dropped(),
        2_560 - 256,
        "the reader was lapped by what it did not read"
    );

    // A batch longer than the half-lane limit is split into batches, none lost or reordered.
    let long: Vec<[u8; 8]> = (0..300u64).map(u64::to_le_bytes).collect();
    let long_refs: Vec<&[u8]> = long.iter().map(|f| f.as_slice()).collect();
    let fresh = attach(&w);
    assert_eq!(w.publish_batch(&long_refs), 300);
    let mut got = Vec::new();
    while let Some(f) = fresh.try_recv() {
        got.push(u64::from_le_bytes(f.try_into().unwrap()));
    }
    assert_eq!(
        got,
        (44..300).collect::<Vec<u64>>(),
        "the newest 256 of 300, in order"
    );
}

/// A reader holds the ring's eventfd, so it can write it: spurious edges for the other readers
/// of **that ring**. The victim stops waiting on the edge after 64 empty wakes in 10 ms and
/// polls on a 1 ms timer for 100 ms (§3.3): at most a thousand looks a second, and a genuine frame
/// waits at most about a millisecond.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_writes_the_eventfd_makes_others_poll_at_one_ms_and_no_more() {
    let w = Arc::new(BroadcastWriter::create(256, 64, 4).unwrap());
    let victim = Arc::new(attach(&w));
    let waiting = {
        let v = Arc::clone(&victim);
        tokio::spawn(async move { v.recv().await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    let fd = wake_fd(&w);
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

    assert!(
        victim.spurious_wakes() >= 64,
        "a flood of writes to the ring's eventfd must engage the guard: {} spurious wakes counted",
        victim.spurious_wakes()
    );
    let looks = victim.timer_looks();
    assert!(
        (100..=650).contains(&looks),
        "under a flood the victim polls on a 1 ms timer: {looks} timer looks in 0.5 s, expected \
         between 100 and 650 (never one per write)"
    );

    // Once the flood stops, a genuine frame still reaches it within the poll window.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = std::time::Instant::now();
    assert!(w.publish(&7u32.to_le_bytes()));
    let got = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .expect("the frame after the flood")
        .unwrap();
    assert_eq!(got.unwrap(), 7u32.to_le_bytes());
    assert!(
        t.elapsed() < Duration::from_millis(50),
        "a genuine frame after a flood took {:?}",
        t.elapsed()
    );
}

/// A relay with no live sink reads nothing: the future that was reading is dropped, and the word it
/// set parked must go with it, or every later frame writes to a reader that is not there.
#[tokio::test(flavor = "current_thread")]
async fn an_idle_relay_costs_the_writer_no_write() {
    let w = BroadcastWriter::create(256, 64, 4).unwrap();
    let relay = Arc::new(attach(&w));
    let reading = {
        let r = Arc::clone(&relay);
        tokio::spawn(async move { r.recv().await })
    };
    until("the relay parks", || w.parked_readers() == 1).await;
    // The last sink goes: the relay stops reading.
    reading.abort();
    let _ = reading.await;
    assert_eq!(
        w.parked_readers(),
        0,
        "a reader whose recv was dropped is not parked: the writer would wake it for ever"
    );
    let before = w.wakes();
    for i in 0..1_000u32 {
        w.publish(&i.to_le_bytes());
    }
    assert_eq!(
        w.wakes() - before,
        0,
        "1,000 frames published to a relay that reads nothing cost the writer write(2) calls"
    );
    // At its first sink it resumes at the live tails: the frames it ignored are not replayed.
    relay.resume_at_live();
    assert!(w.publish(&9u32.to_le_bytes()));
    assert_eq!(relay.recv().await.unwrap(), 9u32.to_le_bytes());
    assert_eq!(
        relay.dropped(),
        0,
        "frames it chose not to read are not a lap"
    );
}

/// A frame published but not announced (`publish_deferred`, the combining writer's pass) is
/// announced by one `notify` at the end of the pass, and by the next ordinary publish if the caller
/// forgot: no frame is left unannounced.
#[tokio::test(flavor = "current_thread")]
async fn deferred_publishes_are_announced_once_by_notify_or_by_the_next_publish() {
    let w = BroadcastWriter::create(256, 64, 4).unwrap();
    let r = Arc::new(attach(&w));
    let task = {
        let r = Arc::clone(&r);
        tokio::spawn(async move {
            let mut got = Vec::new();
            while got.len() < 12 {
                got.push(u32::from_le_bytes(
                    r.recv().await.unwrap().try_into().unwrap(),
                ));
            }
            got
        })
    };
    until("the reader parks", || w.parked_readers() == 1).await;
    let before = w.wakes();
    for i in 0..4u32 {
        assert!(w.publish_deferred(&i.to_le_bytes()));
    }
    assert_eq!(
        w.wakes() - before,
        0,
        "a deferred publish announces nothing"
    );
    w.notify();
    assert_eq!(
        w.wakes() - before,
        1,
        "the end of the pass announces the pass once"
    );
    until("the reader reads the pass and parks", || {
        w.parked_readers() == 1 && r.published() == 4
    })
    .await;
    for i in 4..8u32 {
        assert!(w.publish_deferred(&i.to_le_bytes()));
    }
    // The caller forgot `notify`: the next ordinary publish announces all of it.
    assert!(w.publish(&8u32.to_le_bytes()));
    for i in 9..12u32 {
        w.publish_deferred(&i.to_le_bytes());
    }
    w.notify();
    assert_eq!(task.await.unwrap(), (0..12).collect::<Vec<u32>>());
}

/// A slot the writer left mid-write (a hostile or stuck writer) is polled on a 1 ms timer, never
/// spun on and never read: the frame behind it waits, the thread does not burn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_slot_is_polled_not_spun() {
    let w = BroadcastWriter::create(8, 64, 2).unwrap();
    let r = Arc::new(attach(&w));
    // The writer's own mapping: slot 0 "being written" and the tail already past it.
    unsafe {
        AtomicU64::from_ptr(w.data.as_ptr().add(BCAST_DATA_HEADER) as *mut u64)
            .store(BCAST_WRITING, Ordering::Release);
    }
    w.tail().store(1, Ordering::Release);
    let reading = {
        let r = Arc::clone(&r);
        tokio::spawn(async move { r.recv().await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        r.stuck_slots() >= 1,
        "a slot left mid-write must be counted as stuck"
    );
    let looks = r.timer_looks();
    assert!(
        (100..=330).contains(&looks),
        "a stuck slot is polled on a 1 ms timer: {looks} timer looks in 0.3 s, expected between \
         100 and 330 (and not zero: parked for ever, nor millions: spinning)"
    );
    assert!(!reading.is_finished(), "a half-written slot is not a frame");
    // The writer finishes the slot: the frame arrives within the poll interval.
    unsafe {
        let slot = w.data.as_ptr().add(BCAST_DATA_HEADER);
        (slot.add(8) as *mut u32).write_unaligned(4);
        std::ptr::copy_nonoverlapping(5u32.to_le_bytes().as_ptr(), slot.add(BCAST_SLOT_HDR), 4);
        AtomicU64::from_ptr(slot as *mut u64).store(0, Ordering::Release);
    }
    let got = tokio::time::timeout(Duration::from_secs(2), reading)
        .await
        .expect("the frame once the slot is whole")
        .unwrap();
    assert_eq!(got.unwrap(), 5u32.to_le_bytes());
}

// ---------------------------------------------------------------------------------------------
// The adaptive spin (the owner's decision: long while frames arrive, 64 looks when they stop).
// ---------------------------------------------------------------------------------------------

/// The rule, driven by the lengths of waits it is told of: warm at or under 100 µs (4 × the last wait),
/// cold over it or before any, fixed spins take no budget.
#[test]
fn the_spin_budget_is_four_times_the_last_wait_while_it_is_short_and_nothing_when_it_is_long() {
    let rule = SpinRule::new();
    assert_eq!(
        rule.budget_ns(),
        0,
        "a reader that has waited for nothing yet is cold"
    );
    let now = mono_ns();
    rule.note_wait(Some(now - 20_000));
    let b = rule.budget_ns();
    assert!(
        (80_000..=80_000 + 50_000).contains(&b),
        "a wait of 20 µs warms the spin to 4 × 20 µs, got {b} ns"
    );
    rule.note_wait(Some(mono_ns() - 150_000));
    assert_eq!(
        rule.budget_ns(),
        0,
        "a wait of 150 µs (over 100 µs) cools the spin at once"
    );
    rule.note_wait(Some(mono_ns() - 5_000));
    assert!(
        rule.budget_ns() >= 20_000,
        "one short wait warms it again at once, got {} ns",
        rule.budget_ns()
    );
    rule.note_wait(None);
    assert!(
        rule.budget_ns() > 0,
        "a frame found at the first look says nothing about waits"
    );
    rule.fix(1_000);
    assert_eq!(rule.budget_ns(), 0, "a fixed spin has no time budget");
    rule.adapt();
    assert!(
        rule.budget_ns() > 0,
        "back to the rule, it keeps what it measured"
    );
}

/// A spin never goes past its budget: it makes at least its floor of looks, then looks until its
/// time is spent, and stops.
#[test]
fn a_spin_with_nothing_to_find_makes_its_floor_of_looks_and_stops_at_its_budget() {
    let rule = SpinRule::new();
    rule.note_wait(Some(mono_ns() - 10_000)); // budget 40 µs
    let mut looks = 0u64;
    let t = std::time::Instant::now();
    let end = rule.run(&mut || {
        looks += 1;
        Look::<()>::Empty
    });
    let took = t.elapsed();
    assert!(matches!(end, Look::Empty));
    assert!(
        looks >= u64::from(SPIN_ITERS),
        "the floor is {SPIN_ITERS} looks, made {looks}"
    );
    assert!(
        took >= Duration::from_micros(40) && took < Duration::from_millis(100),
        "a spin of budget 40 µs ran {took:?}"
    );
    // Cold: the floor and no more.
    rule.note_wait(Some(mono_ns() - 500_000));
    let mut looks = 0u64;
    rule.run(&mut || {
        looks += 1;
        Look::<()>::Empty
    });
    assert_eq!(
        looks,
        u64::from(SPIN_ITERS),
        "a cold spin is the floor of looks"
    );
    // Fixed: exactly its looks.
    rule.fix(7);
    let mut looks = 0u64;
    rule.run(&mut || {
        looks += 1;
        Look::<()>::Empty
    });
    assert_eq!(looks, 7);
}

/// A frame stamped with its publish time (octets 0–8) and its number (octets 8–12).
fn stamped(seq: u32) -> [u8; 12] {
    let mut f = [0u8; 12];
    f[..8].copy_from_slice(&mono_ns().to_le_bytes());
    f[8..].copy_from_slice(&seq.to_le_bytes());
    f
}

/// What one reader thread saw: each frame's latency from stamp to hand-over after its warm-up, and
/// how often the reader parked.
struct Seen {
    latencies: Vec<u64>,
    parks: u64,
}

/// A reader on a thread of its own (a current-thread runtime, as a forwarder's reader task would
/// find itself on a worker): reads until the one-octet end frame.
fn read_thread(fds: RingFds, warm: u32) -> std::thread::JoinHandle<Seen> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let r = BroadcastReader::from_fds(fds).unwrap();
            let mut latencies = Vec::new();
            while let Some(f) = r.recv().await {
                if f.len() != 12 {
                    break;
                }
                let at = mono_ns();
                let stamp = u64::from_le_bytes(f[..8].try_into().unwrap());
                if u32::from_le_bytes(f[8..].try_into().unwrap()) >= warm {
                    latencies.push(at.saturating_sub(stamp));
                }
            }
            Seen {
                latencies,
                parks: r.parks(),
            }
        })
    })
}

/// Publish `n` frames `gap` apart (the writer spins between them: a sleep is a millisecond), then the
/// end frame, and return what each of `readers` readers saw.
fn paced_run(readers: usize, n: u32, warm: u32, gap: Duration) -> Vec<Seen> {
    let w = BroadcastWriter::create(256, 64, 8).unwrap();
    let threads: Vec<_> = (0..readers)
        .map(|_| read_thread(w.register_consumer().unwrap(), warm))
        .collect();
    // The readers are in place once each has taken its page; give them a moment to be waiting.
    std::thread::sleep(Duration::from_millis(50));
    for seq in 0..n {
        assert!(w.publish(&stamped(seq)));
        let until = std::time::Instant::now() + gap;
        while std::time::Instant::now() < until {
            std::hint::spin_loop();
        }
    }
    for _ in 0..20 {
        w.publish(&[0]);
        std::thread::sleep(Duration::from_millis(1));
    }
    threads.into_iter().map(|t| t.join().unwrap()).collect()
}

fn p50(v: &[u64]) -> u64 {
    let mut v = v.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

/// **The gates the adaptive spin exists to meet.** Frames 20 µs apart: one reader's p50 is about a
/// microsecond or under (a parked wake costs 8–9 µs) and four readers' p50s lie within 2 µs of one
/// another (the writer no longer serialises four wakes), and the reader did not park for them (the
/// mechanism: a reader that parks pays the kernel's wake). Best of three attempts: the machine is
/// shared and a descheduled thread costs one attempt, not the property.
///
/// The writer and every reader are busy for the whole run, so each needs a core: with fewer than
/// five cores only the one reader is held to its gates, and on a single core there is nothing to
/// measure.
#[test]
fn under_steady_paced_traffic_one_reader_waits_about_a_microsecond_and_four_agree_within_two() {
    const N: u32 = 5_000;
    const WARM: u32 = 500;
    let gap = Duration::from_micros(20);
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    if cores < 2 {
        eprintln!("skipped: the writer and a reader each need a core, and there is one");
        return;
    }
    let readers = if cores < 5 { 0 } else { 4 };
    if readers == 0 {
        eprintln!("four readers at once skipped: they and the writer need five cores, not {cores}");
    }
    let mut last = String::new();
    for attempt in 0..3 {
        let one = paced_run(1, N, WARM, gap);
        let four = paced_run(readers, N, WARM, gap);
        let p_one = p50(&one[0].latencies);
        let p_four: Vec<u64> = four.iter().map(|s| p50(&s.latencies)).collect();
        let spread = p_four.iter().max().unwrap_or(&0) - p_four.iter().min().unwrap_or(&0);
        let parks = one[0].parks + four.iter().map(|s| s.parks).sum::<u64>();
        last = format!(
            "attempt {attempt}: one reader p50 {p_one} ns, {readers} readers p50 {p_four:?} ns \
             (spread {spread} ns), {parks} parks in {} frames",
            (1 + readers) * N as usize
        );
        // A spin catches the frame in about a microsecond or under (the bench's gate, 0.2 µs pinned);
        // this test runs unpinned beside others, so it bounds the p50 at 4 µs, half of what a parked
        // wake costs (8,000 ns and over), and asserts the mechanism: the reader did not park.
        if p_one <= 4_000 && spread <= 2_000 && parks <= u64::from(N) / 10 {
            return;
        }
    }
    panic!("the adaptive spin missed its gates three times in a row; {last}");
}

/// This thread's CPU time, user and system (`RUSAGE_THREAD`), in nanoseconds.
fn thread_cpu_ns() -> u64 {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut u) }, 0);
    let tv = |t: libc::timeval| t.tv_sec as u64 * 1_000_000_000 + t.tv_usec as u64 * 1_000;
    tv(u.ru_utime) + tv(u.ru_stime)
}

/// **The other half:** a reader that traffic has left costs nothing. After 300 frames 20 µs apart (a
/// warm, spinning reader) nothing is published for a second: the reader's thread uses under 30 ms of
/// CPU in it (3%; a spin of 64 looks and one of 400 µs, then parked on the eventfd).
#[test]
fn a_reader_that_traffic_has_left_is_near_idle_over_a_quiet_second() {
    let w = BroadcastWriter::create(256, 64, 4).unwrap();
    let fds = w.register_consumer().unwrap();
    let reader = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let r = BroadcastReader::from_fds(fds).unwrap();
            // Until the last frame: a reader the writer laps (a loaded machine) loses some of the
            // 300 to the ring, and a count of 300 would then wait for frames never published.
            loop {
                let f = r.recv().await.expect("a frame");
                if u32::from_le_bytes(f[8..12].try_into().unwrap()) == 299 {
                    break;
                }
            }
            let (cpu0, parks0) = (thread_cpu_ns(), r.parks());
            let quiet = tokio::time::timeout(Duration::from_secs(1), r.recv()).await;
            assert!(quiet.is_err(), "nothing was published in the quiet second");
            (thread_cpu_ns() - cpu0, r.parks() - parks0)
        })
    });
    std::thread::sleep(Duration::from_millis(50));
    for seq in 0..300 {
        assert!(w.publish(&stamped(seq)));
        let until = std::time::Instant::now() + Duration::from_micros(20);
        while std::time::Instant::now() < until {
            std::hint::spin_loop();
        }
    }
    let (cpu_ns, parks) = reader.join().unwrap();
    assert!(
        cpu_ns < 30_000_000,
        "the reader used {} ms of CPU in a quiet second: a spin that traffic has left must fall \
         to 64 looks and park (parks in the second: {parks})",
        cpu_ns / 1_000_000
    );
    // The reader parks on the eventfd and stays: a stale edge from the last frames' announcements may
    // wake it once or twice to find nothing, but its parks do not grow with the second.
    assert!(
        (1..=5).contains(&parks),
        "a quiet second is a few parks on the eventfd, not a loop: {parks}"
    );
}

// ---------------------------------------------------------------------------------------------
// Security review: a reader holds the wake eventfd and can write it.
// ---------------------------------------------------------------------------------------------

/// **F1 (High).** An eventfd write at the counter's ceiling fails with `EAGAIN` and produces no
/// edge, so a reader that drains the counter and writes `u64::MAX - 1` once would leave every later
/// write of the writer without an edge: the parked readers would sleep for ever. The writer treats
/// `EAGAIN` as "no edge was made": it drains the counter and writes again; and a parked reader waits
/// on the edge for a bounded time ([`PARK_BACKSTOP`]), so a lost edge is latency, never liveness.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reader_that_saturates_the_wake_eventfd_cannot_leave_the_others_parked_for_ever() {
    let w = Arc::new(BroadcastWriter::create(256, 64, 4).unwrap());
    let attacker = w.register_consumer().unwrap();
    let victim = Arc::new(attach(&w));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
    let reading = {
        let victim = Arc::clone(&victim);
        tokio::spawn(async move {
            while let Some(f) = victim.recv().await {
                let _ = tx.send(u32::from_le_bytes(f.try_into().unwrap()));
            }
        })
    };
    for _ in 0..100_000 {
        if w.parked_readers() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    // Drain the counter, then write the largest value an eventfd takes: the counter is at its ceiling.
    let mut counter = [0u8; 8];
    unsafe { libc::read(attacker.wake.as_raw_fd(), counter.as_mut_ptr().cast(), 8) };
    let big = (u64::MAX - 1).to_ne_bytes();
    assert_eq!(
        unsafe { libc::write(attacker.wake.as_raw_fd(), big.as_ptr().cast(), 8) },
        8
    );
    // The victim takes its one edge, looks, finds nothing and parks again.
    for _ in 0..100_000 {
        if victim.spurious_wakes() >= 1 && w.parked_readers() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(w.publish(&7u32.to_le_bytes()));
    let got = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await;
    assert!(
        matches!(got, Ok(Some(7))),
        "a frame published after a reader saturated the wake eventfd never reached the parked \
         reader: the writer's write at the counter's ceiling made no edge and it did not notice \
         ({got:?})"
    );
    reading.abort();
}

/// **F3 (Medium).** Each empty wake used to re-arm an adaptive spin of up to 400 µs from the last
/// frame's wait, so a reader writing the eventfd a few thousand times a second (under the guard's
/// 64 in 10 ms) kept the victim's thread busy. A wake that finds nothing cools the spin: the next
/// look is the floor of 64 looks.
#[test]
fn empty_wakes_a_few_thousand_a_second_do_not_keep_a_warm_reader_busy() {
    let w = Arc::new(BroadcastWriter::create(256, 64, 4).unwrap());
    let attacker = w.register_consumer().unwrap();
    let fds = w.register_consumer().unwrap();
    let victim = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let r = BroadcastReader::from_fds(fds).unwrap();
            // Warm: two frames 50 µs apart.
            r.recv().await.unwrap();
            r.recv().await.unwrap();
            let cpu0 = thread_cpu_ns();
            let quiet = tokio::time::timeout(Duration::from_secs(1), r.recv()).await;
            assert!(quiet.is_err());
            (thread_cpu_ns() - cpu0, r.spin_budget_ns())
        })
    });
    std::thread::sleep(Duration::from_millis(50));
    assert!(w.publish(&stamped(0)));
    let until = std::time::Instant::now() + Duration::from_micros(50);
    while std::time::Instant::now() < until {
        std::hint::spin_loop();
    }
    assert!(w.publish(&stamped(1)));
    // The attacker writes the wake eventfd every 400 µs for a second: 2,500 wakes a second, which is
    // under the guard's 64 in 10 ms.
    let start = std::time::Instant::now();
    let one = 1u64.to_ne_bytes();
    while start.elapsed() < Duration::from_millis(1_100) {
        unsafe { libc::write(attacker.wake.as_raw_fd(), one.as_ptr().cast(), 8) };
        let next = std::time::Instant::now() + Duration::from_micros(400);
        while std::time::Instant::now() < next {
            std::hint::spin_loop();
        }
    }
    let (cpu_ns, budget) = victim.join().unwrap();
    assert!(
        cpu_ns < 150_000_000,
        "the victim used {} ms of CPU in a second of empty wakes: each one re-armed a spin of up to \
         400 µs (budget now {budget} ns)",
        cpu_ns / 1_000_000
    );
    assert_eq!(budget, 0, "an empty wake cools the spin");
}
