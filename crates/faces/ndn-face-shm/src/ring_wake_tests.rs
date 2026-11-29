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
/// would leave the reader parked for ever, which the timeout turns into a failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_reader_is_woken_by_a_frame_published_after_the_last_notify() {
    const ROUNDS: u32 = 10_000;
    let w = Arc::new(BroadcastWriter::create(256, 64, 4).unwrap());
    let r = attach(&w);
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
                    "round {round} ({}): the frame was never announced: the reader stayed parked \
                     (a lost wakeup)",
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
