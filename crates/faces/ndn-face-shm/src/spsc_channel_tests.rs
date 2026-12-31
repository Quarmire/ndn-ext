//! The channel lanes of an `SpscFace` and its `SpscHandle` (channel.md §14.9): a channel frame
//! travels on the lane of its class, never on the NDN rings toward the app, with the same room
//! and refusal rules as the unix socket's side lane. A child module of `spsc`, so that it can
//! reach the lanes themselves.

use super::*;
use ndn_transport::Transport;

/// A face with its channel lanes and the handle of its peer, over an NDN ring of `capacity`
/// slots of `slot` octets and the lanes of the default geometry.
fn channel_pair(id: u64, capacity: u32, slot: u32) -> (SpscFace, SpscHandle) {
    use std::os::unix::net::UnixStream;
    let (face, fds) = SpscFace::create_anon_channel_with(FaceId(id), capacity, slot).unwrap();
    let (a, b) = UnixStream::pair().unwrap();
    let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    send_fds(a.as_raw_fd(), &raw).unwrap();
    drop(fds);
    let recvd: [OwnedFd; CHANNEL_FDS] = recv_fds(b.as_raw_fd(), CHANNEL_FDS)
        .unwrap()
        .try_into()
        .unwrap();
    (face, SpscHandle::from_channel_fds(recvd).unwrap())
}

fn marked(len: usize, fill: u8) -> Bytes {
    let mut v = vec![fill; len];
    v[0] = ndn_transport::SIDE_MARKER;
    Bytes::from(v)
}

const CLASSES: [SideClass; 2] = [SideClass::Datagram, SideClass::Stream];

fn ndn_packet() -> Bytes {
    Bytes::from_static(&[0x06, 0x05, 1, 2, 3, 4, 5])
}

/// A face made without lanes, and one whose app has not opened them, carry no channel frame
/// and say so (`side_frame_max` 0, `NotCarried`): the forwarder then installs no route to
/// them, and a client that predates the lanes is never sent a frame it would read as an
/// NDN packet. Once the app opens them, both classes are carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_face_carries_no_channel_frame_before_its_app_opens_the_lanes() {
    let (bare, _fds) = SpscFace::create_anon_with(FaceId(90), 16, 256).unwrap();
    assert_eq!(bare.side_frame_max(), 0);
    assert!(!bare.side_stream_lane());
    for class in CLASSES {
        assert!(!bare.side_carries(class));
        assert_eq!(
            bare.forward_side(marked(40, 1), class),
            Err(SideRefused::NotCarried)
        );
        assert_eq!(
            bare.send_side(marked(40, 1), class).await,
            Err(SideRefused::NotCarried)
        );
    }

    let (face, handle) = channel_pair(91, 16, 256);
    assert!(face.side_stream_lane(), "the lane exists, closed");
    assert_eq!(face.side_frame_max(), 0, "not opened");
    assert!(!handle.channel_open());
    for class in CLASSES {
        assert!(!face.side_carries(class));
        assert_eq!(
            face.forward_side(marked(40, 1), class),
            Err(SideRefused::NotCarried)
        );
    }
    assert_eq!(
        handle.try_send_datagram(&marked(40, 1)),
        Err(SideRefused::NotCarried)
    );
    assert_eq!(
        handle.try_send_stream(&marked(40, 1)),
        Err(SideRefused::NotCarried)
    );

    assert!(handle.open_channel());
    assert!(handle.channel_open());
    assert_eq!(face.side_frame_max(), 256 - CHANNEL_RECORD_HEAD);
    for class in CLASSES {
        assert!(face.side_carries(class));
    }
}

/// A channel frame crosses byte-identical on the lane of its class in both directions, the
/// engine's frames as a record that says which face they arrived over, the app's datagram
/// frame on the NDN ring (where the reader peels it by its marker) and its stream frame on
/// the stream lane; the largest frame fits, one octet more is `TooLarge` with the lane's
/// own limit, an NDN packet or nothing is `Malformed`, and **no channel frame is ever on
/// the NDN ring toward the app**.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_frame_crosses_on_the_lane_of_its_class_and_not_on_the_ndn_ring() {
    use std::time::Duration;
    const SLOT: u32 = 256;
    let (face, handle) = channel_pair(92, 16, SLOT);
    assert!(handle.open_channel());
    let dmax = SLOT as usize - CHANNEL_RECORD_HEAD;
    let smax = STREAM_LANE_SLOT as usize - CHANNEL_RECORD_HEAD;
    assert_eq!(
        (handle.datagram_frame_max(), handle.stream_frame_max()),
        (dmax, smax)
    );
    let wait = Duration::from_secs(2);

    // engine → app, each class, with and without an ingress.
    let d = marked(dmax, 0x11);
    face.forward_side_from(d.clone(), SideClass::Datagram, FaceId(7))
        .unwrap();
    let got = tokio::time::timeout(wait, handle.recv_datagram())
        .await
        .expect("timed out")
        .expect("closed");
    assert_eq!(got, (FaceId(7), d));
    let s = marked(smax, 0x22);
    face.send_side(s.clone(), SideClass::Stream).await.unwrap();
    let got = tokio::time::timeout(wait, handle.recv_stream())
        .await
        .expect("timed out")
        .expect("closed");
    assert_eq!(got, (FaceId::INVALID, s));

    // app → engine: a datagram frame on the NDN ring, a stream frame on the stream lane.
    let up_d = marked(dmax, 0x33);
    handle.try_send_datagram(&up_d).unwrap();
    let got = tokio::time::timeout(wait, face.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(got, up_d);
    let up_s = marked(smax, 0x44);
    handle.send_stream(&up_s).await.unwrap();
    let got = tokio::time::timeout(wait, face.recv_side_stream())
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(got, up_s);

    // Over the lane's slot: refused whole, with its limit; nothing is sent.
    assert_eq!(
        face.forward_side(marked(dmax + 1, 1), SideClass::Datagram),
        Err(SideRefused::TooLarge {
            size: dmax + 1,
            max: dmax
        })
    );
    assert_eq!(
        face.forward_side(marked(smax + 1, 1), SideClass::Stream),
        Err(SideRefused::TooLarge {
            size: smax + 1,
            max: smax
        })
    );
    assert_eq!(
        handle.try_send_datagram(&marked(dmax + 1, 1)),
        Err(SideRefused::TooLarge {
            size: dmax + 1,
            max: dmax
        })
    );
    assert_eq!(
        handle.try_send_stream(&marked(smax + 1, 1)),
        Err(SideRefused::TooLarge {
            size: smax + 1,
            max: smax
        })
    );
    // Not a channel frame: an NDN packet, or nothing.
    let ndn = ndn_packet();
    for class in CLASSES {
        for bad in [ndn.clone(), Bytes::new()] {
            assert_eq!(
                face.forward_side(bad.clone(), class),
                Err(SideRefused::Malformed)
            );
            assert_eq!(
                face.send_side(bad, class).await,
                Err(SideRefused::Malformed)
            );
        }
    }
    assert_eq!(handle.try_send_datagram(&ndn), Err(SideRefused::Malformed));
    assert_eq!(handle.try_send_stream(&ndn), Err(SideRefused::Malformed));

    // The NDN rings carried none of it, and carry an NDN packet as ever.
    assert!(handle.try_recv().is_none());
    assert!(face.try_recv().is_none());
    face.send_bytes(ndn.clone()).await.unwrap();
    assert_eq!(handle.recv_bytes().await, Some(ndn));
}

/// A full stream lane toward the app holds the stream and nothing else: the datagram lane
/// and the NDN ring go on (a channel's stream never holds an NDN packet or a datagram
/// frame back), `forward_side` refuses `Full` at once and `side_room_for` says so, and
/// `send_side` waits and lands, in order, behind what the lane holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_stream_lane_holds_the_stream_and_neither_a_datagram_nor_an_ndn_packet() {
    use std::time::Duration;
    let (face, handle) = channel_pair(93, 16, 256);
    assert!(handle.open_channel());
    for i in 0..STREAM_LANE_CAPACITY {
        assert_eq!(
            face.forward_side(marked(60, i as u8 + 1), SideClass::Stream),
            Ok(()),
            "frame {i} fits the lane"
        );
    }
    assert_eq!(
        face.forward_side(marked(60, 99), SideClass::Stream),
        Err(SideRefused::Full),
        "a full lane is refused, never waited on"
    );
    assert!(!face.side_room(SideClass::Stream));
    assert!(!face.side_room_for(&marked(60, 9), SideClass::Stream));

    // The datagram lane and the NDN ring are not held.
    assert!(face.side_room(SideClass::Datagram));
    assert_eq!(
        face.forward_side(marked(60, 5), SideClass::Datagram),
        Ok(())
    );
    assert_eq!(
        handle.recv_datagram().await,
        Some((FaceId::INVALID, marked(60, 5)))
    );
    let ndn = ndn_packet();
    face.send_bytes(ndn.clone()).await.unwrap();
    assert_eq!(handle.recv_bytes().await, Some(ndn));

    // send_side waits for the app to read.
    let mut waiting = Box::pin(face.send_side(marked(61, 5), SideClass::Stream));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut waiting)
            .await
            .is_err(),
        "send_side on a full lane waits"
    );
    let first = handle.recv_stream().await.unwrap();
    assert_eq!(first.1, marked(60, 1));
    tokio::time::timeout(Duration::from_secs(2), &mut waiting)
        .await
        .expect("room made, the waiting send completes")
        .unwrap();
    for i in 1..STREAM_LANE_CAPACITY {
        let got = handle.recv_stream().await.unwrap();
        assert_eq!(got.1, marked(60, i as u8 + 1), "in order");
    }
    assert_eq!(handle.recv_stream().await.unwrap().1, marked(61, 5));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), handle.recv_stream())
            .await
            .is_err(),
        "the refused frame was not pushed"
    );
}

/// A full datagram lane toward the app refuses a datagram frame `Full` at once (the forwarder
/// counts it lost: a datagram is dropped visibly) and keeps every frame it took, in order,
/// without touching the stream lane.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_datagram_lane_refuses_full_and_keeps_what_it_took() {
    let (face, handle) = channel_pair(95, 16, 256);
    assert!(handle.open_channel());
    for i in 0..DATAGRAM_LANE_CAPACITY {
        let mut frame = vec![0u8; 40];
        frame[1..3].copy_from_slice(&[(i >> 8) as u8, i as u8]);
        assert_eq!(
            face.forward_side(Bytes::from(frame), SideClass::Datagram),
            Ok(())
        );
    }
    assert_eq!(
        face.forward_side(marked(40, 9), SideClass::Datagram),
        Err(SideRefused::Full)
    );
    assert!(!face.side_room_for(&marked(40, 9), SideClass::Datagram));
    assert!(face.side_room_for(&marked(40, 9), SideClass::Stream));
    assert_eq!(face.forward_side(marked(40, 9), SideClass::Stream), Ok(()));
    for i in 0..DATAGRAM_LANE_CAPACITY {
        let (_, frame) = handle.recv_datagram().await.unwrap();
        assert_eq!(&frame[1..3], &[(i >> 8) as u8, i as u8], "in order");
    }
    assert!(handle.recv_stream().await.is_some());
}

/// The app's end: a datagram send never waits (`Full` when the NDN ring has no slot,
/// `datagram_ready` completes when the engine reads one), and a stream send waits for the
/// engine's stream lane and lands in order, while the datagram path goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_apps_datagram_send_never_waits_and_its_stream_send_waits_for_the_lane() {
    use std::time::Duration;
    let (face, handle) = channel_pair(96, 4, 128);
    assert!(handle.open_channel());
    for i in 0..4 {
        handle.try_send_datagram(&marked(40, i + 1)).unwrap();
    }
    assert_eq!(
        handle.try_send_datagram(&marked(40, 9)),
        Err(SideRefused::Full)
    );
    assert!(!handle.datagram_room());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), handle.datagram_ready())
            .await
            .is_err(),
        "no room while the ring is full"
    );
    assert_eq!(face.recv_bytes().await.unwrap(), marked(40, 1));
    tokio::time::timeout(Duration::from_secs(2), handle.datagram_ready())
        .await
        .expect("room made")
        .expect("the engine lives");
    handle.try_send_datagram(&marked(40, 5)).unwrap();

    for i in 0..STREAM_LANE_CAPACITY {
        handle.try_send_stream(&marked(50, i as u8 + 1)).unwrap();
    }
    assert_eq!(
        handle.try_send_stream(&marked(50, 99)),
        Err(SideRefused::Full)
    );
    assert!(!handle.stream_room());
    let held = marked(51, 7);
    let mut waiting = Box::pin(handle.send_stream(&held));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut waiting)
            .await
            .is_err(),
        "a stream send on a full lane waits"
    );
    assert_eq!(face.recv_side_stream().await.unwrap(), marked(50, 1));
    tokio::time::timeout(Duration::from_secs(2), &mut waiting)
        .await
        .expect("room made, the waiting send completes")
        .unwrap();
    for i in 1..STREAM_LANE_CAPACITY {
        assert_eq!(
            face.recv_side_stream().await.unwrap(),
            marked(50, i as u8 + 1),
            "in order"
        );
    }
    assert_eq!(face.recv_side_stream().await.unwrap(), marked(51, 7));
}

/// A stream send that waits ends `Closed` when the handle is cancelled, not never.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_stream_send_ends_closed_when_the_handle_is_cancelled() {
    let (_face, mut handle) = channel_pair(97, 4, 128);
    let cancel = tokio_util::sync::CancellationToken::new();
    handle.set_cancel(cancel.clone());
    assert!(handle.open_channel());
    for i in 0..STREAM_LANE_CAPACITY {
        handle.try_send_stream(&marked(50, i as u8 + 1)).unwrap();
    }
    let held = marked(51, 7);
    let waiting = handle.send_stream(&held);
    tokio::pin!(waiting);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut waiting)
            .await
            .is_err()
    );
    cancel.cancel();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
            .await
            .expect("cancelled, the wait ends"),
        Err(SideRefused::Closed)
    );
}

/// `side_room_for` answers for the frame in hand with the refusals `forward_side` makes first:
/// a full lane has no room for a frame it would take, and a frame it refuses another way (an
/// NDN packet, one over the lane's slot) is no frame to wait for room for, since waiting
/// would end in the same refusal, later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn side_room_for_a_frame_reads_what_forward_side_checks() {
    let (face, handle) = channel_pair(98, 16, 100);
    assert!(handle.open_channel());
    let dmax = 100 - CHANNEL_RECORD_HEAD;
    let fits = marked(40, 1);
    let over = marked(dmax + 1, 1);
    let ndn = ndn_packet();
    for class in CLASSES {
        assert!(face.side_room_for(&fits, class), "an empty lane has room");
    }
    for _ in 0..DATAGRAM_LANE_CAPACITY {
        assert_eq!(face.forward_side(fits.clone(), SideClass::Datagram), Ok(()));
    }
    assert!(!face.side_room_for(&fits, SideClass::Datagram));
    assert!(
        face.side_room_for(&over, SideClass::Datagram),
        "TooLarge, not Full: nothing to wait for"
    );
    assert!(
        face.side_room_for(&ndn, SideClass::Datagram),
        "Malformed, not Full: nothing to wait for"
    );
    assert!(
        face.side_room_for(&fits, SideClass::Stream),
        "the stream lane is another ring"
    );
}

/// A frame `forward_side` pushes wakes a reader that parked on its lane, as `send_side`
/// does: a relay that only ever calls `forward_side` must not strand its peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_side_wakes_a_parked_reader_on_either_lane() {
    use std::sync::Arc;
    use std::time::Duration;
    let (face, handle) = channel_pair(99, 16, 128);
    assert!(handle.open_channel());
    let handle = Arc::new(handle);
    for class in CLASSES {
        let reading = tokio::spawn({
            let handle = Arc::clone(&handle);
            async move {
                match class {
                    SideClass::Datagram => handle.recv_datagram().await,
                    SideClass::Stream => handle.recv_stream().await,
                }
            }
        });
        // Long enough for the reader to spin out and park on the wake pipe.
        tokio::time::sleep(Duration::from_millis(200)).await;
        face.forward_side_from(marked(50, 7), class, FaceId(3))
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), reading)
            .await
            .expect("the parked reader woke")
            .unwrap();
        assert_eq!(got, Some((FaceId(3), marked(50, 7))));
    }
}

/// `forward_side_from` is called from the reader tasks of every face that routes to this
/// one: a lane has one producer in law and many in fact, so a push must be exclusive. Eight
/// threads push 300 tagged frames each at once; the peer sees every frame once, intact, in
/// each producer's own order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_producers_never_tear_or_lose_a_frame_on_a_lane() {
    use std::sync::Arc;
    use std::time::Duration;
    const PRODUCERS: usize = 8;
    const EACH: u32 = 300;
    let (face, handle) = channel_pair(100, 16, 64);
    assert!(handle.open_channel());
    let face = Arc::new(face);
    let tagged = |p: usize, seq: u32| {
        let mut v = vec![p as u8; 48];
        v[0] = ndn_transport::SIDE_MARKER;
        v[1..5].copy_from_slice(&seq.to_be_bytes());
        Bytes::from(v)
    };
    // Producers stop when the test ends, whichever way: a failed assertion must not
    // leave threads spinning on a lane nobody drains.
    struct Stop(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _stop_on_exit = Stop(Arc::clone(&stop));
    let mut pushers = Vec::new();
    for p in 0..PRODUCERS {
        let (face, stop) = (Arc::clone(&face), Arc::clone(&stop));
        pushers.push(tokio::task::spawn_blocking(move || {
            for seq in 0..EACH {
                let frame = tagged(p, seq);
                loop {
                    match face.forward_side_from(frame.clone(), SideClass::Stream, FaceId(p as u64))
                    {
                        Ok(()) => break,
                        Err(SideRefused::Full) if !stop.load(Ordering::Relaxed) => {
                            std::thread::yield_now()
                        }
                        Err(_) => return,
                    }
                }
            }
        }));
    }
    let mut next = [0u32; PRODUCERS];
    let reading = async {
        for _ in 0..PRODUCERS as u32 * EACH {
            let (ingress, got) = handle.recv_stream().await.expect("the lane is open");
            assert_eq!(got.len(), 48, "a frame is whole");
            let p = got[5] as usize;
            assert!(
                got[5..].iter().all(|b| *b == p as u8) && p < PRODUCERS,
                "a frame is one producer's, not two interleaved"
            );
            assert_eq!(
                ingress,
                FaceId(p as u64),
                "the record names its own frame's face"
            );
            let seq = u32::from_be_bytes(got[1..5].try_into().unwrap());
            assert_eq!(seq, next[p], "producer {p}'s frames arrive in its order");
            next[p] += 1;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), reading)
        .await
        .expect("every frame arrived");
    for pusher in pushers {
        pusher.await.unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), handle.recv_stream())
            .await
            .is_err(),
        "no frame twice"
    );
}

/// Eight threads push tagged frames onto a ring of two slots through `push` while this thread
/// pops them with `pop`: every frame arrives once, whole, in its producer's order, and no
/// push is ever refused for anything but a full ring (`push` retries on that itself). There is
/// no clock: the popping goes on until every producer has returned and the ring is empty, so a
/// failure (a refusal, a torn or misordered frame) is recorded, never waited out, and a producer
/// that still pushes is still drained.
fn hammer_a_two_slot_ring(
    push: impl Fn(Bytes) -> Result<(), String> + Sync,
    mut pop: impl FnMut() -> Option<Bytes>,
) {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    const PRODUCERS: usize = 8;
    const EACH: u32 = 20_000;
    let failure: Mutex<Option<String>> = Mutex::new(None);
    let fail = |why: String| {
        failure.lock().unwrap().get_or_insert(why);
    };
    let running = AtomicUsize::new(PRODUCERS);
    let mut next = [0u32; PRODUCERS];
    let mut seen = 0u32;
    std::thread::scope(|scope| {
        for p in 0..PRODUCERS {
            let (push, fail, running) = (&push, &fail, &running);
            scope.spawn(move || {
                for seq in 0..EACH {
                    let mut v = vec![p as u8; 16];
                    v[0] = ndn_transport::SIDE_MARKER;
                    v[1..5].copy_from_slice(&seq.to_be_bytes());
                    if let Err(e) = push(Bytes::from(v)) {
                        fail(format!("producer {p} was refused frame {seq}: {e}"));
                        break;
                    }
                }
                running.fetch_sub(1, Ordering::AcqRel);
            });
        }
        loop {
            let finished = running.load(Ordering::Acquire) == 0;
            let Some(got) = pop() else {
                if finished {
                    break;
                }
                std::thread::yield_now();
                continue;
            };
            let p = got.get(5).map_or(usize::MAX, |b| *b as usize);
            if got.len() != 16 || p >= PRODUCERS || !got[5..].iter().all(|b| *b == p as u8) {
                fail("a frame is not whole and one producer's".to_owned());
                continue;
            }
            let seq = u32::from_be_bytes(got[1..5].try_into().unwrap());
            if seq != next[p] {
                fail(format!(
                    "producer {p}'s frame {seq} came when {} was due",
                    next[p]
                ));
            }
            next[p] = seq + 1;
            seen += 1;
        }
    });
    assert_eq!(*failure.lock().unwrap(), None);
    assert_eq!(seen, PRODUCERS as u32 * EACH, "every frame arrived once");
}

/// A push that finds the ring full asks whether the peer corrupted its cursors (a read cursor
/// out of range closes the face: the ring would never have room). That look reads both cursors
/// while the other producers push and the reader pops, so a head read before several pops and
/// pushes, set against the tail read after them, shows more unread slots than the ring holds:
/// an honest peer's ring called corrupt, its owner closed, every frame behind it lost. The
/// look must be one the pushes cannot move under. Here the engine's side: the face's
/// `send_bytes` push the e2a ring, which the handle reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_ring_is_never_called_corrupt_while_the_other_producers_push_on_the_engines_side() {
    let (face, handle) = channel_pair(103, 2, 64);
    assert!(handle.open_channel());
    let rt = tokio::runtime::Handle::current();
    hammer_a_two_slot_ring(
        |frame| {
            rt.block_on(face.send_bytes(frame))
                .map_err(|e| format!("{e:?}: {:?}", face.closed_reason()))
        },
        || handle.try_recv(),
    );
    assert_eq!(face.closed_reason(), None);
}

/// [`a_full_ring_is_never_called_corrupt_while_the_other_producers_push_on_the_engines_side`]
/// for the app's side: the handle's datagram sends ride the a2e ring and the face reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_ring_is_never_called_corrupt_while_the_other_producers_push_on_the_apps_side() {
    let (face, handle) = channel_pair(104, 2, 64);
    assert!(handle.open_channel());
    hammer_a_two_slot_ring(
        |frame| loop {
            match handle.try_send_datagram(&frame) {
                Err(SideRefused::Full) => std::thread::yield_now(),
                other => return other.map_err(|e| format!("{e:?}: {:?}", handle.closed_reason())),
            }
        },
        || face.try_recv(),
    );
    assert_eq!(handle.closed_reason(), None);
}

/// The app's NDN ring (a2e) has one producer in law and, on a handle, several in fact: the
/// connection's sender pushes NDN packets (`send_bytes`) while the node's channel hub, on
/// its own thread, sends datagram frames that ride the same ring (`try_send_datagram`). Two
/// pushes that load the write cursor together both store `tail + 1`, and a later push rewinds
/// the cursor behind the read cursor the forwarder's reader has already advanced: the reader
/// sees more "unread" slots than the ring holds, closes the face as corrupted, and the
/// device's node loses the forwarder for good (the e2e `stolen` scenario failed that way in
/// about half its runs). Four threads send datagram frames and four send NDN packets at
/// once; the face reads every one of them once, whole, in each producer's order, and never
/// closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_handle_senders_never_corrupt_the_apps_ring() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    const PRODUCERS: usize = 8;
    const EACH: u32 = 2_000;
    let (face, handle) = channel_pair(102, 16, 64);
    assert!(handle.open_channel());
    let handle = Arc::new(handle);
    let tagged = |p: usize, seq: u32| {
        let mut v = vec![p as u8; 48];
        v[0] = if p.is_multiple_of(2) {
            ndn_transport::SIDE_MARKER
        } else {
            0x06
        };
        v[1..5].copy_from_slice(&seq.to_be_bytes());
        Bytes::from(v)
    };
    struct Stop(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _stop_on_exit = Stop(Arc::clone(&stop));
    let rt = tokio::runtime::Handle::current();
    let mut pushers = Vec::new();
    for p in 0..PRODUCERS {
        let (handle, stop, rt) = (Arc::clone(&handle), Arc::clone(&stop), rt.clone());
        pushers.push(tokio::task::spawn_blocking(move || {
            for seq in 0..EACH {
                let frame = tagged(p, seq);
                if !p.is_multiple_of(2) {
                    if rt.block_on(handle.send_bytes(frame)).is_err() {
                        return;
                    }
                    continue;
                }
                loop {
                    match handle.try_send_datagram(&frame) {
                        Ok(()) => break,
                        Err(SideRefused::Full) if !stop.load(Ordering::Relaxed) => {
                            std::thread::yield_now()
                        }
                        Err(_) => return,
                    }
                }
            }
        }));
    }
    let mut next = [0u32; PRODUCERS];
    let mut seen = 0u32;
    let deadline = Instant::now() + Duration::from_secs(60);
    while seen < PRODUCERS as u32 * EACH {
        assert_eq!(
            face.closed_reason(),
            None,
            "the face closed on its app's ring after {seen} frames"
        );
        assert!(Instant::now() < deadline, "only {seen} frames arrived");
        let Some(got) = face.try_recv() else {
            tokio::task::yield_now().await;
            continue;
        };
        assert_eq!(got.len(), 48, "a frame is whole");
        let p = got[5] as usize;
        assert!(
            p < PRODUCERS && got[5..].iter().all(|b| *b == p as u8),
            "a frame is one producer's, not two interleaved"
        );
        let seq = u32::from_be_bytes(got[1..5].try_into().unwrap());
        assert_eq!(seq, next[p], "producer {p}'s frames arrive in its order");
        next[p] += 1;
        seen += 1;
    }
    for pusher in pushers {
        pusher.await.unwrap();
    }
    assert_eq!(face.try_recv(), None, "no frame twice");
    assert_eq!(face.closed_reason(), None);
}

/// A record that is none: on the datagram lane it is dropped and counted and the next frame
/// is read; on the stream lane, which cannot skip a frame and keep its order, it closes the
/// lane with a reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_is_none_is_dropped_on_the_datagram_lane_and_closes_the_stream_lane() {
    let (face, handle) = channel_pair(101, 16, 128);
    assert!(handle.open_channel());
    let lanes = face.lanes.as_deref().unwrap();
    assert!(lanes.datagram.try_push_record(&[], b"junk, no marker"));
    assert!(lanes.datagram.try_push_record(&[], &[0]));
    face.forward_side_from(marked(40, 3), SideClass::Datagram, FaceId(5))
        .unwrap();
    assert_eq!(
        handle.recv_datagram().await,
        Some((FaceId(5), marked(40, 3)))
    );
    assert_eq!(handle.malformed_records(), 2);

    assert!(lanes.stream.try_push_record(&[], b"junk, no marker"));
    assert_eq!(handle.recv_stream().await, None);
    assert!(handle.channel_failure().is_some());
    face.forward_side(marked(40, 4), SideClass::Stream).unwrap();
    assert_eq!(
        handle.recv_stream().await,
        None,
        "a closed lane stays closed"
    );
}

#[test]
fn a_channel_record_names_the_face_and_holds_the_frame() {
    let frame = marked(20, 7);
    let mut record = channel_record_head(FaceId(0x0102_0304_0506_0708)).to_vec();
    record.extend_from_slice(&frame);
    assert_eq!(
        parse_channel_record(&Bytes::from(record.clone())),
        Some((FaceId(0x0102_0304_0506_0708), frame))
    );
    // No ingress is u64::MAX.
    assert_eq!(
        channel_record_head(FaceId::INVALID),
        [0, 255, 255, 255, 255, 255, 255, 255, 255]
    );
    // Not records: too short, no marker at the head, no marker at the frame.
    let mut no_head_marker = record.clone();
    no_head_marker[0] = 1;
    let mut no_frame_marker = record;
    no_frame_marker[CHANNEL_RECORD_HEAD] = 1;
    for bad in [
        vec![],
        vec![0; CHANNEL_RECORD_HEAD],
        no_head_marker,
        no_frame_marker,
    ] {
        assert_eq!(parse_channel_record(&Bytes::from(bad)), None);
    }
}

/// The handoff gives a client the lanes when the engine made the face with them, and a client
/// of an engine that did not gets the NDN rings alone and says it has no lanes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_handoff_hands_over_the_lanes_when_the_face_has_them() {
    for with_lanes in [true, false] {
        let token = mint_token().unwrap();
        let path = control_socket_path(&token);
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (face, server) = if with_lanes {
            let (face, fds) = SpscFace::create_anon_channel(FaceId(102)).unwrap();
            (face, tokio::spawn(serve_fd_handoff(listener, token, fds)))
        } else {
            let (face, fds) = SpscFace::create_anon(FaceId(103)).unwrap();
            (face, tokio::spawn(serve_fd_handoff(listener, token, fds)))
        };
        let cpath = path.clone();
        let handle = tokio::task::spawn_blocking(move || connect_fd_handoff(&cpath, &token))
            .await
            .unwrap()
            .expect("handshake");
        server.await.unwrap().expect("server handoff");
        assert_eq!(handle.has_channel_lanes(), with_lanes);
        assert_eq!(handle.open_channel(), with_lanes);
        assert_eq!(face.side_frame_max() > 0, with_lanes);
        if with_lanes {
            face.forward_side(marked(40, 1), SideClass::Stream).unwrap();
            assert!(handle.recv_stream().await.is_some());
        }
        std::fs::remove_file(&path).ok();
    }
}

#[tokio::test]
async fn transport_send_batch_and_side_room_ready_work_over_erased_face() {
    let (spsc, handle) = channel_pair(110, 16, 256);
    assert!(handle.open_channel());
    let face = std::sync::Arc::new(ndn_transport::Face::from_transport(spsc));

    // Verify Face::send_batch routes through SpscFace::send_batch for full batches.
    let batch: Vec<Bytes> = (0u8..12)
        .map(|i| Bytes::from(vec![0x05, 0x02, 0xBB, i]))
        .collect();
    face.send_batch(&batch, Some(FaceId(3))).await.unwrap();
    for expected in &batch {
        assert_eq!(handle.recv_bytes().await.as_ref(), Some(expected));
    }

    // Fill the stream lane completely, then confirm side_room_ready wakes via RoomPipe.
    for i in 0..STREAM_LANE_CAPACITY {
        face.forward_side(marked(60, i as u8), SideClass::Stream)
            .unwrap();
    }
    assert!(!face.side_room(SideClass::Stream));

    let sample = marked(60, 0);
    let waiter = {
        let face = std::sync::Arc::clone(&face);
        let len = sample.len();
        tokio::spawn(async move { face.side_room_ready(SideClass::Stream, len).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    assert!(handle.recv_stream().await.is_some());
    let woke = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("side_room_ready must wake via RoomPipe")
        .unwrap();
    assert_eq!(woke, Some(()));
    assert!(face.side_room(SideClass::Stream));

    // Re-fill and drop the peer handle: side_room_ready must wake on PeerGone
    // and side_room_for must report true so callers hit Closed instead of stalling.
    face.forward_side(marked(60, 99), SideClass::Stream)
        .unwrap();
    assert!(!face.side_room_for(&sample, SideClass::Stream));
    let waiter = {
        let face = std::sync::Arc::clone(&face);
        let len = sample.len();
        tokio::spawn(async move { face.side_room_ready(SideClass::Stream, len).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    drop(handle);
    let woke = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("peer death must wake side_room_ready")
        .unwrap();
    assert_eq!(woke, Some(()));
    assert!(face.side_room_for(&sample, SideClass::Stream));
}
