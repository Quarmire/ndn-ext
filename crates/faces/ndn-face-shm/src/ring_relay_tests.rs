//! The relay reader as a face (SHAPES-RING §5.4, §5.5, stage 3's ring side): an `UP` record that
//! reaches it advances its page's words, the forwarder's feedback becomes the datagram hold and the
//! sink limit, everything else it is handed is refused, and the writer's view honours the relay
//! slot alone. A child module of [`ring_carrier`](super).

use super::*;
use ndn_transport::{SideFeedback, SideHeader, SideKind, UpOp, UpRecord};
use std::os::fd::AsRawFd;

const SECRET: RingSecret = [0x5a; 32];
const RELAY_SECRET: RingSecret = [0x33; 32];

fn ring_name(tag: &str) -> Name {
    format!(
        "/ring-relay-test/{}/{tag}/32=chan/32=ring/00ff",
        std::process::id()
    )
    .parse()
    .unwrap()
}

fn config() -> RingConfig {
    RingConfig {
        relay_secret: Some(RELAY_SECRET),
        ..RingConfig::default()
    }
}

/// A ring with a relay slot, its writer, the relay reader's face and an audience reader's.
async fn ring_of(tag: &str, config: &RingConfig) -> (RingFace, RingFace, RingFace) {
    let name = ring_name(tag);
    let writer = RingFace::offer_with(FaceId(1), &name, &SECRET, 300, config)
        .await
        .unwrap();
    let relay = RingFace::attach_relay(FaceId(2), &name, &SECRET, &RELAY_SECRET)
        .await
        .unwrap();
    let audience = RingFace::attach(FaceId(3), &name, &SECRET).await.unwrap();
    (writer, relay, audience)
}

fn up(op: UpOp) -> Bytes {
    Bytes::copy_from_slice(&UpRecord { id: 7, op }.encode())
}

/// A frame of `kind` and `class` with a valid header, padded with zeros to `len` octets.
fn of_kind(kind: SideKind, class: SideClass, len: usize) -> Bytes {
    let mut v = vec![0u8; len];
    v[..10].copy_from_slice(&SideHeader::new(class, kind, 7).unwrap().encode());
    Bytes::from(v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keep_that_reaches_the_ring_face_advances_the_keeps_word_and_sink_limit() {
    let (writer, relay, _audience) = ring_of("keep", &config()).await;
    let view = writer
        .relay_view()
        .expect("a ring with a relay slot has a view");
    assert_eq!((view.keeps(), view.unsubs(), view.sink_limit()), (0, 0, 0));

    // What the engine does: hand the UP record to the route's source, then tell it the limit.
    relay
        .forward_side(up(UpOp::Keep), SideClass::Datagram)
        .unwrap();
    relay.side_feedback(SideFeedback {
        hold: false,
        sink_limit: 1150,
        ..SideFeedback::default()
    });
    assert_eq!((view.keeps(), view.sink_limit()), (1, 1150));
    relay
        .send_side(up(UpOp::Keep), SideClass::Datagram)
        .await
        .unwrap();
    assert_eq!(view.keeps(), 2, "send_side takes it as forward_side does");
    relay
        .forward_side(up(UpOp::Unsub), SideClass::Datagram)
        .unwrap();
    assert_eq!(
        (view.keeps(), view.unsubs()),
        (2, 1),
        "an Unsub is counted and is no Keep"
    );
    relay.side_feedback(SideFeedback {
        hold: false,
        sink_limit: 900,
        ..SideFeedback::default()
    });
    assert_eq!(view.sink_limit(), 900, "the limit follows the table");
    relay.side_feedback(SideFeedback {
        hold: true,
        sink_limit: 0,
        ..SideFeedback::default()
    });
    assert_eq!(
        (view.sink_limit(), view.datagram_held()),
        (900, true),
        "a hold told with no limit (0: not told) leaves the limit as it was"
    );
    relay.side_feedback(SideFeedback {
        hold: false,
        sink_limit: 0,
        ..SideFeedback::default()
    });
    assert!(!view.datagram_held());
    assert_eq!(
        writer.stats().published,
        0,
        "an UP record is a note in the page, never a frame on the ring"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_reader_carries_an_up_record_and_nothing_else() {
    let (writer, relay, audience) = ring_of("refuse", &config()).await;
    let view = writer.relay_view().unwrap();
    assert_eq!(relay.side_frame_max(), 46, "an UP record");
    assert!(relay.side_carries(SideClass::Datagram));
    assert!(!relay.side_carries(SideClass::Stream));
    assert!(
        relay.side_stream_lane(),
        "its stream lane is read, not written"
    );

    let query = of_kind(SideKind::Query, SideClass::Datagram, 46);
    let data = of_kind(SideKind::Data, SideClass::Datagram, 80);
    let stream_data = of_kind(SideKind::Data, SideClass::Stream, 80);
    let checkpoint = of_kind(SideKind::Checkpoint, SideClass::Stream, 80);
    for (what, f, class) in [
        ("a QUERY", &query, SideClass::Datagram),
        ("a data frame", &data, SideClass::Datagram),
        ("a stream data frame", &stream_data, SideClass::Stream),
        ("a checkpoint", &checkpoint, SideClass::Stream),
        (
            "a Keep on the stream class",
            &up(UpOp::Keep),
            SideClass::Stream,
        ),
    ] {
        assert_eq!(
            relay.forward_side(f.clone(), class),
            Err(SideRefused::NotCarried),
            "{what}: forward_side"
        );
        assert_eq!(
            relay.send_side(f.clone(), class).await,
            Err(SideRefused::NotCarried),
            "{what}: send_side"
        );
    }
    // An NDN-looking or garbled frame, and an UP record that does not parse.
    let mut padded = up(UpOp::Keep).to_vec();
    padded[30] = 1;
    for (what, f) in [
        (
            "an NDN packet",
            Bytes::from_static(&[0x05, 0x10, 0x01, 0x02]),
        ),
        ("an UP record with a nonzero pad", Bytes::from(padded)),
        ("an UP record with an unknown op", {
            let mut v = up(UpOp::Keep).to_vec();
            v[10] = 9;
            Bytes::from(v)
        }),
        (
            "a truncated header",
            Bytes::from_static(&[0x00, 0x24, 1, 2]),
        ),
    ] {
        assert_eq!(
            relay.forward_side(f, SideClass::Datagram),
            Err(SideRefused::Malformed),
            "{what}"
        );
    }
    assert_eq!(
        (view.keeps(), view.unsubs(), view.sink_limit()),
        (0, 0, 0),
        "nothing refused touched the page"
    );
    assert_eq!(writer.stats().published, 0);

    // An audience reader carries nothing out, an UP record included, and tells nobody anything.
    assert_eq!(audience.side_frame_max(), 0);
    assert!(!audience.side_carries(SideClass::Datagram));
    assert_eq!(
        audience.forward_side(up(UpOp::Keep), SideClass::Datagram),
        Err(SideRefused::NotCarried)
    );
    audience.side_feedback(SideFeedback {
        hold: true,
        sink_limit: 5,
        ..SideFeedback::default()
    });
    assert_eq!(
        (view.keeps(), view.sink_limit(), view.datagram_held()),
        (0, 0, false),
        "an audience reader's face writes no word the writer reads"
    );
    // The writer's own end carries what it always did.
    assert_eq!(writer.side_frame_max(), 300);
    assert!(writer.side_carries(SideClass::Datagram) && writer.side_carries(SideClass::Stream));
    assert!(writer.relay_view().is_some() && relay.relay_view().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_reader_keeps_a_malformed_or_wrong_class_frame_out_of_the_pipeline() {
    let (writer, relay, _audience) = ring_of("pipeline", &config()).await;
    // The writer's own checks refuse these; a hostile writer would not run them: publish raw.
    let End::Writer { ring, .. } = &writer.end else {
        panic!("a writer")
    };
    let stream_class_on_d = of_kind(SideKind::Data, SideClass::Stream, 80);
    let unmarked = Bytes::from(vec![0x01u8; 80]);
    let short = of_kind(SideKind::Data, SideClass::Datagram, 20);
    let good = of_kind(SideKind::Data, SideClass::Datagram, 80);
    for f in [&stream_class_on_d, &unmarked, &short, &good] {
        ring.publish(f);
    }
    let got = tokio::time::timeout(Duration::from_secs(3), relay.recv_bytes())
        .await
        .expect("the good frame")
        .unwrap();
    assert_eq!(
        got, good,
        "the relay face yields the one channel frame of its lane"
    );
    assert_eq!(relay.stats().malformed, 3);
    // And on the stream lane: a datagram-class frame is no stream frame.
    ring.try_send_stream(&of_kind(SideKind::Data, SideClass::Datagram, 80))
        .unwrap();
    let stream_good = of_kind(SideKind::Data, SideClass::Stream, 80);
    ring.try_send_stream(&stream_good).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), relay.recv_side_stream())
        .await
        .expect("the stream frame")
        .unwrap();
    assert_eq!(got, stream_good);
    assert_eq!(relay.stats().malformed, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sink_without_room_sets_the_hold_the_writer_honours_and_room_returning_wakes_it() {
    let (writer, relay, _audience) = ring_of("hold", &config()).await;
    let view = writer.relay_view().unwrap();
    assert!(!view.datagram_held());
    // Nothing is held: the room is there at once.
    tokio::time::timeout(Duration::from_secs(1), writer.datagram_room())
        .await
        .expect("room with no hold");

    relay.side_feedback(SideFeedback {
        hold: true,
        sink_limit: 1150,
        ..SideFeedback::default()
    });
    assert!(view.datagram_held());
    let waiting = {
        let w = std::sync::Arc::new(writer);
        let w2 = std::sync::Arc::clone(&w);
        (w, tokio::spawn(async move { w2.datagram_room().await }))
    };
    let (writer, room) = waiting;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !room.is_finished(),
        "the carrier waits while the hold is set"
    );
    // The engine says it again for each frame it drops: the stamp is refreshed, nothing is woken.
    relay.side_feedback(SideFeedback {
        hold: true,
        sink_limit: 1150,
        ..SideFeedback::default()
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!room.is_finished());

    relay.side_feedback(SideFeedback {
        hold: false,
        sink_limit: 1150,
        ..SideFeedback::default()
    });
    tokio::time::timeout(Duration::from_secs(2), room)
        .await
        .expect("the carrier wakes when room returns")
        .unwrap();
    assert!(!view.datagram_held());
    assert_eq!(writer.stats().published, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_that_is_not_refreshed_goes_stale_and_the_lane_is_no_longer_held() {
    let config = RingConfig {
        timing: RingTiming {
            hold_fresh: Duration::from_millis(300),
            ..RingTiming::default()
        },
        ..config()
    };
    let (writer, relay, _audience) = ring_of("stale", &config).await;
    let view = writer.relay_view().unwrap();
    relay.side_feedback(SideFeedback {
        hold: true,
        sink_limit: 0,
        ..SideFeedback::default()
    });
    assert!(view.datagram_held());
    // datagram_room does not wait on a hold that has gone stale.
    tokio::time::timeout(Duration::from_secs(3), writer.datagram_room())
        .await
        .expect("a stale hold stops holding");
    assert!(!view.datagram_held());
    relay.side_feedback(SideFeedback {
        hold: true,
        sink_limit: 0,
        ..SideFeedback::default()
    });
    assert!(view.datagram_held(), "a refreshed hold holds again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_attach_counter_counts_audience_readers_and_a_ring_without_a_relay_has_no_view() {
    let (writer, _relay, _audience) = ring_of("attaches", &config()).await;
    assert_eq!(
        writer.attaches(),
        1,
        "the audience reader; the forwarder is not counted"
    );
    let name = ring_name("attaches");
    let _second = RingFace::attach(FaceId(9), &name, &SECRET).await.unwrap();
    assert_eq!(writer.attaches(), 2);

    let plain_name = ring_name("plain");
    let plain = RingFace::offer(FaceId(4), &plain_name, &SECRET, 200)
        .await
        .unwrap();
    assert!(plain.relay_view().is_none(), "no relay slot, no relay view");
    assert_eq!(plain.attaches(), 0);
    let reader = RingFace::attach(FaceId(5), &plain_name, &SECRET)
        .await
        .unwrap();
    assert_eq!(plain.attaches(), 1);
    assert_eq!(reader.attaches(), 0, "a reader has none to count");
    assert!(reader.relay_view().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sealed_ring_still_refuses_a_write_through_the_relay_readers_fds() {
    let name = ring_name("sealed");
    let writer = RingFace::offer_with(FaceId(1), &name, &SECRET, 300, &config())
        .await
        .unwrap();
    let path = control_path(&name).unwrap();
    let cap = capability_token(&name, &SECRET);
    let relay_token = relay_capability_token(&name, &RELAY_SECRET);
    let fds = tokio::task::spawn_blocking(move || {
        connect_broadcast_handoff(&path, &cap, Some(&relay_token))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        fds.role,
        RingRole::Relay,
        "this is the relay slot's descriptor set"
    );
    for (what, fd) in [("data", &fds.data), ("stream", &fds.stream)] {
        let rw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        assert_eq!(
            rw,
            libc::MAP_FAILED,
            "a writable mapping of the {what} lane is refused to the relay slot"
        );
        let n = unsafe { libc::pwrite(fd.as_raw_fd(), [0u8; 8].as_ptr().cast(), 8, 0) };
        assert!(
            n < 0,
            "write(2) of the {what} lane through the relay's fd is refused"
        );
    }
    // By face: a relay reader carries an UP record out and no frame into either lane.
    let reader = RingFace::new(
        FaceId(2),
        End::Reader {
            reader: BroadcastReader::from_fds(fds).unwrap(),
        },
    );
    for class in [SideClass::Datagram, SideClass::Stream] {
        let frame = of_kind(SideKind::Data, class, 80);
        assert_eq!(
            reader.forward_side(frame.clone(), class),
            Err(SideRefused::NotCarried)
        );
        assert_eq!(
            reader.send_side(frame, class).await,
            Err(SideRefused::NotCarried)
        );
    }
    assert_eq!(writer.stats().published, 0);
    assert_eq!(writer.stats().stream_published, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_writer_end_of_a_pass_announces_what_it_deferred() {
    let (writer, _relay, audience) = ring_of("flush", &config()).await;
    let reading = {
        let audience = std::sync::Arc::new(audience);
        let a = std::sync::Arc::clone(&audience);
        tokio::spawn(async move { a.recv_bytes().await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await; // the reader parks
    let wakes = writer.stats().wakes;
    let frame = of_kind(SideKind::Data, SideClass::Datagram, 80);
    writer.forward_side_deferred(frame.clone()).unwrap();
    assert_eq!(
        writer.stats().wakes,
        wakes,
        "a deferred frame is not announced"
    );
    writer.forward_side_flush();
    assert_eq!(
        writer.stats().wakes,
        wakes + 1,
        "forward_side_flush is the pass's one write to the parked reader"
    );
    let got = tokio::time::timeout(Duration::from_millis(500), reading)
        .await
        .expect("the reader wakes at the flush, not at its backstop")
        .unwrap()
        .unwrap();
    assert_eq!(got, frame);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_forwarders_stream_wait_is_declared_in_the_stream_hold_word_and_is_no_datagram_hold() {
    let (writer, relay, audience) = ring_of("streamwait", &config()).await;
    let view = writer.relay_view().unwrap();
    assert!(!view.stream_wait_declared());
    relay.side_feedback(SideFeedback {
        stream_wait: true,
        sink_limit: 1150,
        ..SideFeedback::default()
    });
    assert!(
        view.stream_wait_declared(),
        "stream_wait is the relay slot's declared hold (3.5): the writer does not run its clock"
    );
    assert!(
        !view.datagram_held(),
        "a stream wait paces no datagram: the two holds are two words"
    );
    assert_eq!(view.sink_limit(), 1150);
    // A note that carries stream_wait again refreshes it; a datagram hold note leaves it as told.
    relay.side_feedback(SideFeedback {
        stream_wait: true,
        hold: true,
        ..SideFeedback::default()
    });
    assert!(view.stream_wait_declared() && view.datagram_held());
    relay.side_feedback(SideFeedback {
        stream_wait: false,
        hold: true,
        ..SideFeedback::default()
    });
    assert!(!view.stream_wait_declared(), "the wait ended");
    assert!(
        view.datagram_held(),
        "ending the stream wait does not end the datagram hold"
    );
    // An audience reader's stream_wait is no declaration: only the relay slot's is read.
    audience.side_feedback(SideFeedback {
        stream_wait: true,
        ..SideFeedback::default()
    });
    assert!(!view.stream_wait_declared());
}

/// **Review F2.** A hostile writer's frames that the face drops (malformed, wrong class) must not
/// keep the reader's task in `recv_bytes` for as long as the flood lasts: after a bounded number of
/// skipped frames the call yields, so a `select!` with a cancel or a timer is polled. One poll of the
/// future with a hundred skippable frames waiting must come back `Pending`, every frame counted.
#[tokio::test(flavor = "current_thread")]
async fn a_flood_of_malformed_frames_makes_recv_bytes_yield_every_few_skips() {
    use std::task::{Context, Waker};
    let (writer, relay, _audience) = ring_of("flood", &config()).await;
    let End::Writer { ring, .. } = &writer.end else {
        panic!("a writer")
    };
    let junk = Bytes::from(vec![0x01u8; 80]);
    for _ in 0..100 {
        ring.publish(&junk);
    }
    let good = of_kind(SideKind::Data, SideClass::Datagram, 80);
    ring.publish(&good);

    let mut cx = Context::from_waker(Waker::noop());
    let mut recv = std::pin::pin!(relay.recv_bytes());
    assert!(
        recv.as_mut().poll(&mut cx).is_pending(),
        "one poll skipped all hundred frames without yielding: a flood pins the task"
    );
    assert!(
        relay.stats().malformed <= 64,
        "{} frames skipped in one turn",
        relay.stats().malformed
    );
    // It goes on, and every frame is counted and the good one still arrives.
    assert_eq!(recv.await.unwrap(), good);
    assert_eq!(relay.stats().malformed, 100);
}

/// **Review F2**, the stream lane: the same bound on `recv_side_stream`'s skipped frames (a
/// datagram-class frame in the stream lane is malformed there).
#[tokio::test(flavor = "current_thread")]
async fn a_flood_of_wrong_class_frames_makes_the_stream_read_yield_every_few_skips() {
    use std::task::{Context, Waker};
    let (writer, relay, _audience) = ring_of("floodstream", &config()).await;
    let End::Writer { ring, .. } = &writer.end else {
        panic!("a writer")
    };
    let wrong = of_kind(SideKind::Data, SideClass::Datagram, 80);
    for _ in 0..25 {
        ring.try_send_stream(&wrong).unwrap();
    }
    let good = of_kind(SideKind::Data, SideClass::Stream, 80);
    ring.try_send_stream(&good).unwrap();

    let mut cx = Context::from_waker(Waker::noop());
    let mut recv = std::pin::pin!(relay.recv_side_stream());
    assert!(
        recv.as_mut().poll(&mut cx).is_pending(),
        "one poll skipped every wrong-class frame without yielding"
    );
    assert!(relay.stats().malformed < 25);
    assert_eq!(recv.await.unwrap(), good);
    assert_eq!(relay.stats().malformed, 25);
}

/// **Review F2**, live: under a writer that never stops publishing malformed frames, a `select!`
/// with a timer (what a cancel or a face removal is) fires on a current-thread runtime.
#[test]
fn a_cancel_is_seen_under_a_continuous_flood_of_malformed_frames() {
    use std::sync::atomic::AtomicBool;
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel();
    let thread_stop = Arc::clone(&stop);
    let runtime = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (writer, relay, _audience) = ring_of("floodcancel", &config()).await;
            let End::Writer { ring, .. } = &writer.end else {
                panic!("a writer")
            };
            let (ring, flood_stop) = (Arc::clone(ring), Arc::clone(&thread_stop));
            let flood = std::thread::spawn(move || {
                let junk = vec![0x01u8; 80];
                while !flood_stop.load(Ordering::Relaxed) {
                    ring.publish(&junk);
                }
            });
            let cancelled = tokio::select! {
                _ = relay.recv_bytes() => false,
                _ = tokio::time::sleep(Duration::from_millis(100)) => true,
            };
            tx.send(cancelled).ok();
            thread_stop.store(true, Ordering::Relaxed);
            flood.join().unwrap();
        });
    });
    let seen = rx.recv_timeout(Duration::from_secs(10));
    stop.store(true, Ordering::Relaxed);
    runtime.join().unwrap();
    assert_eq!(
        seen,
        Ok(true),
        "the reader's task never reached its timer under a flood of malformed frames"
    );
}

/// **Review F8.** A secret-bearing type's `Debug` shows no secret: not as an array, not as hex.
#[test]
fn the_debug_of_a_type_that_holds_a_secret_shows_none() {
    let config = RingConfig {
        relay_secret: Some([0xC7; 32]),
        ..RingConfig::default()
    };
    let access = RingAccess {
        relay: Some([0xC7; 32]),
    };
    for (what, shown) in [
        ("RingConfig", format!("{config:?}")),
        ("RingConfig {:#?}", format!("{config:#?}")),
        ("RingAccess", format!("{access:?}")),
        ("RingAccess {:#?}", format!("{access:#?}")),
    ] {
        let lower = shown.to_lowercase();
        assert!(
            !shown.contains("199, 199") && !shown.contains("199,\n") && !lower.contains("c7c7"),
            "{what} shows the secret: {shown}"
        );
        assert!(
            lower.contains("redacted"),
            "{what} says it holds a secret and hides it: {shown}"
        );
    }
    // A config with no relay secret says so: the absence of a secret is not a secret.
    let none = format!("{:?}", RingConfig::default());
    assert!(none.contains("relay_secret: None"), "{none}");
}

/// The writer's end closes the stream lane and writes the end-of-stream frame on the datagram lane.
/// The engine's face reader takes `recv_bytes` -> `Closed` for the face being gone and cancels the
/// stream lane's task, so what the stream lane still holds (a message's last frame, an END and the
/// checkpoint that lists it) must be read first: `recv_bytes` does not answer `Closed` until the
/// stream lane has been read to its end, bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ring_that_closes_at_once_still_delivers_the_stream_frames_it_holds() {
    const N: usize = 12;
    let (writer, relay, _audience) = ring_of("closeatonce", &config()).await;
    let relay = Arc::new(relay);
    let frames: Vec<Bytes> = (0..N)
        .map(|i| {
            let mut v = of_kind(SideKind::Data, SideClass::Stream, 80).to_vec();
            v[40] = i as u8;
            Bytes::from(v)
        })
        .collect();
    for f in &frames {
        writer.forward_side(f.clone(), SideClass::Stream).unwrap();
    }
    drop(writer); // closes the stream lane and writes the end-of-stream frame

    // The stream lane's reader takes its time, as one that waits for a sink's room does.
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream = {
        let (relay, got) = (Arc::clone(&relay), Arc::clone(&got));
        tokio::spawn(async move {
            while let Ok(f) = relay.recv_side_stream().await {
                got.lock().unwrap().push(f);
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
    };
    // The face reader: when it is told the face is closed, the engine cancels the stream task.
    let closed = relay.recv_bytes().await;
    assert!(matches!(closed, Err(FaceError::Closed)));
    stream.abort();
    assert_eq!(
        *got.lock().unwrap(),
        frames,
        "the face was reported closed before its stream lane had been read: frames lost"
    );
    assert_eq!(relay.ended_cleanly(), Some(true));
}

/// A reader that never polls the stream lane and finds nothing in it is not held up by the rule: it
/// is told the ring ended at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_never_reads_the_stream_lane_is_told_the_ring_ended_at_once() {
    let (writer, relay, _audience) = ring_of("closequiet", &config()).await;
    drop(writer);
    let started = std::time::Instant::now();
    assert!(matches!(relay.recv_bytes().await, Err(FaceError::Closed)));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(relay.ended_cleanly(), Some(true));
}

/// A reader that is never going to read the stream frames the ring holds cannot keep the face open
/// for ever: the wait for the stream lane is bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wait_for_an_unread_stream_lane_is_bounded() {
    let (writer, relay, _audience) = ring_of("closebound", &config()).await;
    writer
        .forward_side(
            of_kind(SideKind::Data, SideClass::Stream, 80),
            SideClass::Stream,
        )
        .unwrap();
    drop(writer);
    let started = std::time::Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(5), relay.recv_bytes())
        .await
        .expect("closed within the bound");
    assert!(matches!(closed, Err(FaceError::Closed)));
    assert!(
        started.elapsed() >= Duration::from_millis(500)
            && started.elapsed() < Duration::from_secs(4),
        "an unread frame is waited for, and not for ever: {:?}",
        started.elapsed()
    );
}
