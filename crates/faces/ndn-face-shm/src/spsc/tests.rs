use super::*;
use ndn_transport::Transport;

fn test_name() -> String {
    format!("test-spsc-{}", std::process::id())
}

fn is_cloexec(fd: RawFd) -> bool {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0, "F_GETFD: {}", std::io::Error::last_os_error());
    flags & libc::FD_CLOEXEC != 0
}

/// A record's length word lives in memory the peer writes: one longer than the slot is
/// refused as a corrupt ring (the face closes and says why), never cut to the slot and
/// delivered as a packet the peer did not send — in both the copying and borrowing pop.
#[test]
fn a_length_word_over_the_slot_is_a_corrupt_ring() {
    let (capacity, slot_size) = (4u32, 64u32);
    let words = (16 + capacity as usize * slot_stride(slot_size)) / 4;
    let mut mem = vec![0u32; words];
    let base = mem.as_mut_ptr() as *mut u8;
    unsafe {
        assert!(ring_push(base, 16, 0, 4, capacity, slot_size, b"hello", 0));
        (base.add(16) as *mut u32).write_unaligned(slot_size + 1);
        let popped = ring_pop(base, 16, 0, 4, capacity, slot_size);
        let why = popped
            .expect_err("a length over the slot is refused")
            .to_string();
        assert!(why.contains("length") && why.contains("restart"), "{why}");
        let mut f = Some(|_: &[u8]| ());
        let peeked = ring_peek_consume(base, 16, 0, 4, capacity, slot_size, false, &mut f);
        assert!(peeked.is_err(), "the borrowing pop refuses it too");
    }
}

/// The post-receive step that non-Linux targets rely on (they have no `MSG_CMSG_CLOEXEC`):
/// every received descriptor ends up close-on-exec. Runs here on Linux through the same
/// function, on a descriptor made without the flag.
#[test]
fn mark_cloexec_sets_the_flag_on_every_received_fd() {
    let mut pair = [0 as RawFd; 2];
    assert_eq!(unsafe { libc::pipe(pair.as_mut_ptr()) }, 0);
    let fds: Vec<OwnedFd> = pair
        .iter()
        .map(|&fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    assert!(
        fds.iter().all(|f| !is_cloexec(f.as_raw_fd())),
        "pipe() starts without the flag"
    );
    mark_cloexec(&fds).unwrap();
    assert!(fds.iter().all(|f| is_cloexec(f.as_raw_fd())));
}

/// What `recv_fds` hands back is close-on-exec on every target, whichever way it got there.
#[test]
fn recv_fds_returns_close_on_exec_descriptors() {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut pair = [0 as RawFd; 2];
    assert_eq!(unsafe { libc::pipe(pair.as_mut_ptr()) }, 0);
    let sent: Vec<OwnedFd> = pair
        .iter()
        .map(|&fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    send_fds(a.as_raw_fd(), &[sent[0].as_raw_fd(), sent[1].as_raw_fd()]).unwrap();
    let got = recv_fds(b.as_raw_fd(), 2).unwrap();
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|f| is_cloexec(f.as_raw_fd())));
}

#[test]
fn geometry_validation_rejects_degenerate_and_oversized() {
    // capacity == 0 is the dangerous one: every ring op does `% capacity`, so a
    // peer-declared zero would SIGFPE before this guard.
    assert!(matches!(
        validate_geometry(0, DEFAULT_SLOT_SIZE),
        Err(ShmError::InvalidGeometry)
    ));
    assert!(matches!(
        validate_geometry(DEFAULT_CAPACITY, 0),
        Err(ShmError::InvalidGeometry)
    ));
    // An absurd geometry that would map gigabytes is refused, not trusted.
    assert!(matches!(
        validate_geometry(u32::MAX, u32::MAX),
        Err(ShmError::InvalidGeometry)
    ));
    // The defaults are valid.
    assert!(validate_geometry(DEFAULT_CAPACITY, DEFAULT_SLOT_SIZE).is_ok());
}

// multi_thread runtime so AsyncFd can use the I/O driver.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn face_kind_and_id() {
    let name = test_name();
    let face = SpscFace::create(FaceId(7), &name).unwrap();
    assert_eq!(face.id(), FaceId(7));
    assert_eq!(face.kind(), FaceKind::Shm);
}

/// FOUNDATION PROOF (kernel-enforced single-writer): the producer maps the
/// buffer read-write and hands out a read-only fd; a consumer reads the
/// producer's bytes in place (and sees live updates), but the kernel REFUSES any
/// attempt to obtain a writable mapping of that fd. Integrity + origin without a
/// per-frame signature — forgery is impossible, not merely trusted.
#[test]
fn readonly_handoff_consumer_cannot_write_data_region() {
    let (mut producer, ro_fd) = SharedBuffer::create_ro(4096).unwrap();

    // Producer writes through its read-write mapping.
    producer.as_mut_slice()[..5].copy_from_slice(b"hello");

    // Consumer maps the handed read-only fd and reads the producer's bytes.
    let reader = SharedBufferReader::from_fd(ro_fd.as_raw_fd(), 4096).unwrap();
    assert_eq!(&reader.as_slice()[..5], b"hello");

    // A producer update is visible to the consumer (genuinely shared, zero-copy).
    producer.as_mut_slice()[..5].copy_from_slice(b"world");
    assert_eq!(&reader.as_slice()[..5], b"world");

    // PROOF: the read-only fd cannot be escalated to a writable mapping.
    let attempt = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            ro_fd.as_raw_fd(),
            0,
        )
    };
    let errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(
        attempt,
        libc::MAP_FAILED,
        "kernel must refuse a writable MAP_SHARED mapping of the read-only fd (errno {errno:?})"
    );
    // Permission denial — EACCES on Linux, EPERM on macOS; either confirms the
    // fd's read-only mode blocks the writable mapping.
    assert!(
        matches!(errno, Some(libc::EACCES) | Some(libc::EPERM)),
        "expected a permission-denial errno, got {errno:?}"
    );
}

/// MUTUAL AUTH: a producer that knows the capability authenticates to the
/// consumer AND verifies the consumer — both directions, no secret on the wire.
#[test]
fn mutual_auth_accepts_matching_key() {
    let (mut c, mut s) = std::os::unix::net::UnixStream::pair().unwrap();
    let k = [0x33u8; 32];
    let server = std::thread::spawn(move || mutual_auth_server(&mut s, &k));
    let client = mutual_auth_client(&mut c, &k).unwrap();
    assert!(client, "consumer authenticates the producer");
    assert!(
        server.join().unwrap().unwrap(),
        "producer authenticates the consumer"
    );
}

/// A squatter that does NOT know the capability cannot fool the consumer (its
/// proof fails) — and the consumer never reveals the secret (it sends no proof
/// once it detects the bad producer).
#[test]
fn mutual_auth_rejects_squatter() {
    let (mut c, mut s) = std::os::unix::net::UnixStream::pair().unwrap();
    let real = [0x11u8; 32];
    let wrong = [0x22u8; 32]; // squatter's guess
    let server = std::thread::spawn(move || mutual_auth_server(&mut s, &wrong));
    let client = mutual_auth_client(&mut c, &real).unwrap();
    drop(c); // closing lets the squatter's pending read see EOF (no deadlock)
    assert!(
        !client,
        "consumer must reject a producer that can't prove the capability"
    );
    // The squatter never gets a valid client proof (EOF or mismatch).
    assert!(matches!(server.join().unwrap(), Ok(false) | Err(_)));
}

/// The producer's writable mapping survives closing the RW fd (the mapping, not
/// the fd, carries write access — so no writable fd lingers to be transmitted).
#[test]
fn readonly_handoff_producer_mapping_outlives_rw_fd() {
    let (mut producer, ro_fd) = SharedBuffer::create_ro(64).unwrap();
    // create_ro already closed the RW fd internally; writing still works.
    producer.as_mut_slice()[0] = 0x42;
    let reader = SharedBufferReader::from_fd(ro_fd.as_raw_fd(), 64).unwrap();
    assert_eq!(reader.as_slice()[0], 0x42);
}

#[test]
fn slot_size_for_mtu_no_floor_clamp() {
    // mtu=1024 → 1024 + 16384 = 17408 (already 64-aligned).
    let small = slot_size_for_mtu(1024);
    assert_eq!(small, 17408);
    assert!(small < DEFAULT_SLOT_SIZE + SHM_SLOT_OVERHEAD as u32);
    assert_eq!(slot_size_for_mtu(0), 16384);
}

#[test]
fn slot_size_for_mtu_scales_up_for_large_mtu() {
    let one_mib = slot_size_for_mtu(1024 * 1024);
    assert!(one_mib >= 1024 * 1024 + SHM_SLOT_OVERHEAD as u32);
    assert_eq!(one_mib % 64, 0);
}

#[test]
fn capacity_for_slot_inversely_scales() {
    assert_eq!(capacity_for_slot(DEFAULT_SLOT_SIZE), DEFAULT_CAPACITY);
    let cap_256k = capacity_for_slot(272_384);
    assert!(cap_256k < DEFAULT_CAPACITY);
    assert!(cap_256k >= 16);
    let cap_1m = capacity_for_slot(1_064_960);
    assert_eq!(cap_1m, 16);
}

#[test]
fn slot_size_for_mtu_is_cache_line_aligned() {
    for mtu in [256_000, 512_000, 768_000, 1_000_000, 2_000_000] {
        let s = slot_size_for_mtu(mtu);
        assert_eq!(s % 64, 0, "slot_size_for_mtu({mtu}) = {s} not 64-aligned");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_for_mtu_large_segment_roundtrip() {
    // A Data packet with ~256 KiB content must pass through without
    // exceeding the SHM slot size.
    let name = format!("{}-big", test_name());
    let face = SpscFace::create_for_mtu(FaceId(42), &name, 256 * 1024).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    let payload = Bytes::from(vec![0xABu8; 260_000]);
    handle.send_bytes(payload.clone()).await.unwrap();
    let received = tokio::time::timeout(std::time::Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(received.len(), payload.len());
    assert_eq!(&received[..16], &payload[..16]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_batch_app_to_engine() {
    let name = format!("{}-bae", test_name());
    let face = SpscFace::create(FaceId(20), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    let pkts: Vec<Bytes> = (0u8..16).map(|i| Bytes::from(vec![i; 64])).collect();
    handle.send_batch(&pkts).await.unwrap();

    for i in 0u8..16 {
        let received = tokio::time::timeout(std::time::Duration::from_secs(2), face.recv_bytes())
            .await
            .expect("timed out")
            .unwrap();
        assert_eq!(received.len(), 64);
        assert_eq!(received[0], i);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_batch_engine_to_app() {
    let name = format!("{}-bea", test_name());
    let face = SpscFace::create(FaceId(21), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    let pkts: Vec<Bytes> = (0u8..16).map(|i| Bytes::from(vec![i; 64])).collect();
    face.send_batch(&pkts).await.unwrap();

    for i in 0u8..16 {
        let received = tokio::time::timeout(std::time::Duration::from_secs(2), handle.recv_bytes())
            .await
            .expect("timed out")
            .unwrap();
        assert_eq!(received.len(), 64);
        assert_eq!(received[0], i);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_batch_exceeds_ring_capacity() {
    let name = format!("{}-bfull", test_name());
    let face = SpscFace::create(FaceId(22), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    // Send more packets than the ring can hold so the batch must yield
    // until the engine drains some slots.
    let n = 48usize;
    let pkts: Vec<Bytes> = (0..n)
        .map(|i| Bytes::from(vec![(i & 0xFF) as u8; 32]))
        .collect();

    let send_handle = tokio::spawn({
        let pkts = pkts.clone();
        async move { handle.send_batch(&pkts).await }
    });
    for i in 0..n {
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), face.recv_bytes())
            .await
            .expect("timed out")
            .unwrap();
        assert_eq!(received[0], (i & 0xFF) as u8);
    }
    send_handle.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_to_engine_roundtrip() {
    let name = format!("{}-ae", test_name());
    let face = SpscFace::create(FaceId(1), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    let pkt = Bytes::from_static(b"\x05\x03\x01\x02\x03");
    handle.send_bytes(pkt.clone()).await.unwrap();

    let received = tokio::time::timeout(std::time::Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();

    assert_eq!(received, pkt);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_to_app_roundtrip() {
    let name = format!("{}-ea", test_name());
    let face = SpscFace::create(FaceId(2), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    let pkt = Bytes::from_static(b"\x06\x03\xAA\xBB\xCC");
    face.send_bytes(pkt.clone()).await.unwrap();

    let received = tokio::time::timeout(std::time::Duration::from_secs(2), handle.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();

    assert_eq!(received, pkt);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiple_packets_both_directions() {
    let name = format!("{}-bi", test_name());
    let face = SpscFace::create(FaceId(3), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    for i in 0u8..4 {
        handle.send_bytes(Bytes::from(vec![i; 64])).await.unwrap();
    }
    for i in 0u8..4 {
        let pkt = face.recv_bytes().await.unwrap();
        assert_eq!(&pkt[..], &vec![i; 64][..]);
    }

    for i in 0u8..4 {
        face.send_bytes(Bytes::from(vec![i + 10; 128]))
            .await
            .unwrap();
    }
    for i in 0u8..4 {
        let pkt = handle.recv_bytes().await.unwrap();
        assert_eq!(&pkt[..], &vec![i + 10; 128][..]);
    }
}

// --- zero-copy consume-in-place (recv_with) -------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_with_handle_consumes_in_place() {
    // App/renderer side: face sends, handle consumes the slot in place via a
    // closure that derives a value (a checksum) without allocating a Bytes.
    let name = format!("{}-rwh", test_name());
    let face = SpscFace::create(FaceId(30), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    let payload = Bytes::from((0u8..200).collect::<Vec<_>>());
    let expected: u64 = payload.iter().map(|&b| b as u64).sum();
    face.send_bytes(payload.clone()).await.unwrap();

    // The closure sees the bytes borrowed from the shared slot and returns a
    // derived result; no slot→heap copy on this path.
    let sum = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        handle.recv_with(|slot| {
            assert_eq!(slot.len(), payload.len());
            slot.iter().map(|&b| b as u64).sum::<u64>()
        }),
    )
    .await
    .expect("timed out")
    .expect("closed");
    assert_eq!(sum, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_with_face_consumes_in_place_and_advances() {
    // Engine side: handle sends two packets, face consumes both via recv_with;
    // verify the head advances (second recv sees the second packet, not a
    // re-read of the first).
    let name = format!("{}-rwf", test_name());
    let face = SpscFace::create(FaceId(31), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    handle
        .send_bytes(Bytes::from_static(b"first"))
        .await
        .unwrap();
    handle
        .send_bytes(Bytes::from_static(b"second"))
        .await
        .unwrap();

    let a = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        face.recv_with(|slot| slot.to_vec()),
    )
    .await
    .expect("timed out")
    .unwrap();
    let b = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        face.recv_with(|slot| slot.to_vec()),
    )
    .await
    .expect("timed out")
    .unwrap();
    assert_eq!(&a, b"first");
    assert_eq!(&b, b"second");
}

// --- capability-scoped anonymous region via fd-passing (G11 incr. 2) ---

#[test]
fn anon_region_fd_passing_shares_memory() {
    use std::os::unix::net::UnixStream;

    // Anonymous region (name unlinked immediately) + a marker written in.
    let (region, fd) = ShmRegion::create_anon(4096).unwrap();
    unsafe {
        (region.as_ptr() as *mut u64).write_unaligned(0xFEED_FACE_DEAD_BEEF);
    }

    // Hand the fd to the "peer" over a socketpair via SCM_RIGHTS.
    let (a, b) = UnixStream::pair().unwrap();
    send_fds(a.as_raw_fd(), &[fd.as_raw_fd()]).unwrap();
    let received = recv_fds(b.as_raw_fd(), 1).unwrap();
    assert_eq!(received.len(), 1);

    // The received fd maps the SAME physical region — the marker is visible
    // without any shared name (proves the capability is the fd, not a path).
    let mapped = ShmRegion::from_fd(received[0].as_raw_fd(), 4096).unwrap();
    let seen = unsafe { (mapped.as_ptr() as *const u64).read_unaligned() };
    assert_eq!(
        seen, 0xFEED_FACE_DEAD_BEEF,
        "fd-passed region must share memory"
    );

    // Write through the peer mapping, read through the original → truly shared.
    unsafe {
        (mapped.as_ptr().add(8) as *mut u32).write_unaligned(0x1234_5678);
    }
    let back = unsafe { (region.as_ptr().add(8) as *const u32).read_unaligned() };
    assert_eq!(
        back, 0x1234_5678,
        "writes through the fd mapping must be shared"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anon_face_handle_exchange_over_passed_fds() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    // Engine creates an anonymous, capability-scoped face + the 3 fds to hand
    // the peer. No named SHM object, no named FIFOs.
    let (face, fds) =
        SpscFace::create_anon_with(FaceId(77), DEFAULT_CAPACITY, DEFAULT_SLOT_SIZE).unwrap();

    // Pass the fds over a socketpair (stands in for the control socket the
    // mgmt bootstrap sets up in 2b-tail), then rebuild the handle from them.
    let (a, b) = UnixStream::pair().unwrap();
    send_fds(a.as_raw_fd(), &fds.each_ref().map(AsRawFd::as_raw_fd)).unwrap();
    drop(fds); // release the sender-side copies; the peer holds the dups
    let recvd = recv_fds(b.as_raw_fd(), RING_FDS).unwrap();
    let handle = SpscHandle::from_fds(recvd.try_into().expect("RING_FDS fds")).unwrap();

    // a2e ring: handle → face.
    handle.send_bytes(Bytes::from_static(b"up")).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(&got[..], b"up");

    // e2a ring: face → handle, consumed in place (exercises both new paths).
    face.send_bytes(Bytes::from_static(b"down")).await.unwrap();
    let down = tokio::time::timeout(Duration::from_secs(2), handle.recv_with(|s| s.to_vec()))
        .await
        .expect("timed out")
        .expect("closed");
    assert_eq!(&down[..], b"down");

    drop((a, b));
}

/// F1: the engine's receive is cancel safe. A `recv_flagged` or `recv_with` future polled
/// once and dropped (as a `select!` drops the branch that lost) takes no record with it:
/// the one that yields to the runtime yields before it pops, never between the pop and
/// the return.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_receive_dropped_after_one_poll_loses_no_record() {
    use std::task::{Context, Poll, Waker};
    let (face, fds) = SpscFace::create_anon_with(FaceId(78), 256, 256).unwrap();
    let handle = SpscHandle::from_fds(fds).unwrap();
    let sent: u8 = 200;
    for i in 0..sent {
        handle.send_flagged(&[i], 0).await.unwrap();
    }
    let mut cx = Context::from_waker(Waker::noop());
    let mut got = Vec::new();
    for turn in 0..2 * usize::from(sent) {
        if turn % 2 == 0 {
            let mut recv = std::pin::pin!(face.recv_flagged());
            if let Poll::Ready(r) = recv.as_mut().poll(&mut cx) {
                got.push(r.unwrap().0[0]);
            }
        } else {
            let mut recv = std::pin::pin!(face.recv_with(|s| s[0]));
            if let Poll::Ready(r) = recv.as_mut().poll(&mut cx) {
                got.push(r.unwrap());
            }
        }
        if got.len() == usize::from(sent) {
            break;
        }
    }
    while let Some((rec, _)) = face.try_recv_flagged() {
        got.push(rec[0]);
    }
    assert_eq!(
        got,
        (0..sent).collect::<Vec<_>>(),
        "every record, once, in order"
    );
}

/// F5: a region of the layout before the room words (header 448) is refused by name, with
/// the words that say to update the older side, never mapped at the new offsets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_region_of_the_older_layout_is_refused_saying_update_the_older() {
    let name = format!("{}-skew", test_name());
    let face = SpscFace::create(FaceId(79), &name).unwrap();
    // SAFETY: the magic word is the first 8 octets of the header this face mapped.
    unsafe { (face.shm.as_ptr() as *mut u64).write_unaligned(0x4E44_4E5F_5348_4D00) };
    let Err(e) = SpscHandle::connect(&name) else {
        panic!("the older layout is refused");
    };
    assert!(e.to_string().contains("update the older of the two"), "{e}");
}

/// I3: the in-place receive applies the NDN path's flag rule: a record with a user flag set
/// closes the face, saying so, as `recv_bytes` and `try_recv` do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_with_closes_the_face_on_a_flagged_record() {
    let (face, fds) = SpscFace::create_anon_with(FaceId(80), 16, 256).unwrap();
    let handle = SpscHandle::from_fds(fds).unwrap();
    handle.send_flagged(b"x", 1).await.unwrap();
    let r = face.recv_with(|s| s.to_vec()).await;
    assert!(matches!(r, Err(FaceError::Closed)), "{r:?}");
    assert!(face.closed_reason().is_some_and(|w| w.contains("flags")));
    let (face, fds) = SpscFace::create_anon_with(FaceId(81), 16, 256).unwrap();
    let handle = SpscHandle::from_fds(fds).unwrap();
    handle.send_flagged(b"x", 1).await.unwrap();
    assert!(face.try_recv_with(|s| s.to_vec()).is_none());
    assert!(face.closed_reason().is_some_and(|w| w.contains("flags")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_socket_handshake_round_trip() {
    use std::time::Duration;

    let token = mint_token().unwrap();
    let path = control_socket_path(&token); // derived from the token (Option A)
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();

    let (face, fds) =
        SpscFace::create_anon_with(FaceId(88), DEFAULT_CAPACITY, DEFAULT_SLOT_SIZE).unwrap();

    // Engine serves the fds to the first client presenting the token.
    let server = tokio::spawn(serve_fd_handoff(listener, token, fds));

    // Client derives the same path from its token and connects.
    let cpath = path.clone();
    let handle = tokio::task::spawn_blocking(move || connect_fd_handoff(&cpath, &token))
        .await
        .unwrap()
        .expect("handshake");
    server.await.unwrap().expect("server handoff");

    // The handed-off ring works end to end.
    handle.send_bytes(Bytes::from_static(b"hi")).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(&got[..], b"hi");

    std::fs::remove_file(&path).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_socket_survives_bad_then_serves_good() {
    use std::time::Duration;

    let token = mint_token().unwrap();
    let path = control_socket_path(&token);
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();

    let (face, fds) =
        SpscFace::create_anon_with(FaceId(89), DEFAULT_CAPACITY, DEFAULT_SLOT_SIZE).unwrap();
    let server = tokio::spawn(serve_fd_handoff(listener, token, fds));

    // 1) A WRONG-token connector is rejected — but the loop keeps listening,
    //    so it does NOT consume the one-shot handoff.
    let bad_path = path.clone();
    let bad = tokio::task::spawn_blocking(move || connect_fd_handoff(&bad_path, &[0xAAu8; 32]))
        .await
        .unwrap();
    assert!(bad.is_err(), "wrong token must be refused the fds");

    // 2) The correct client is still served after the bad attempt.
    let good_path = path.clone();
    let handle = tokio::task::spawn_blocking(move || connect_fd_handoff(&good_path, &token))
        .await
        .unwrap()
        .expect("authorized client must still be served");
    server.await.unwrap().expect("server handoff");

    handle.send_bytes(Bytes::from_static(b"ok")).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(&got[..], b"ok");

    std::fs::remove_file(&path).ok();
}

#[test]
fn control_socket_path_is_derived_and_hides_token() {
    let token = mint_token().unwrap();
    // Deterministic for a given token; different tokens → different paths.
    assert_eq!(control_socket_path(&token), control_socket_path(&token));
    assert_ne!(control_socket_path(&token), control_socket_path(&[0u8; 32]));
    // The visible filename must NOT contain the token (one-way hash).
    let name = control_socket_path(&token).to_string_lossy().to_string();
    let tok_hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!name.contains(&tok_hex), "path must not leak the token");
}

// --- zero-copy large-buffer passing (SharedBuffer, G11 incr 3) ---

#[test]
fn shared_buffer_fd_passing_is_zero_copy() {
    use std::os::unix::net::UnixStream;

    // Producer fills a 1 MiB buffer in place (a stand-in render frame).
    let len = 1024 * 1024;
    let (mut buf, fd) = SharedBuffer::create(len).unwrap();
    assert_eq!(buf.len(), len);
    for (i, b) in buf.as_mut_slice().iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }

    // Hand the fd to the consumer (the SCM_RIGHTS utility the control socket
    // uses); the consumer maps and reads IN PLACE — no copy of the payload.
    let (a, b) = UnixStream::pair().unwrap();
    send_fds(a.as_raw_fd(), &[fd.as_raw_fd()]).unwrap();
    drop(fd);
    let recvd = recv_fds(b.as_raw_fd(), 1).unwrap();
    assert_eq!(recvd.len(), 1);

    let view = SharedBuffer::from_fd(recvd[0].as_raw_fd(), len).unwrap();
    let s = view.as_slice();
    assert_eq!(s.len(), len);
    assert_eq!(s[0], 0);
    assert_eq!(s[250], 250);
    assert_eq!(s[251], 0);
    assert_eq!(s[len - 1], ((len - 1) % 251) as u8);

    // Truly shared: a producer write after handoff is visible to the consumer
    // mapping (same physical pages, no copy).
    buf.as_mut_slice()[42] = 0xC3;
    assert_eq!(view.as_slice()[42], 0xC3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_recv_busy_poll_round_trip() {
    let name = format!("{}-trecv", test_name());
    let face = SpscFace::create(FaceId(50), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    // Empty ring → None (non-blocking).
    assert!(face.try_recv().is_none());

    // handle → face: busy-poll until the packet appears.
    handle
        .send_bytes(Bytes::from_static(b"poll"))
        .await
        .unwrap();
    let got = loop {
        if let Some(p) = face.try_recv() {
            break p;
        }
        std::hint::spin_loop();
    };
    assert_eq!(&got[..], b"poll");

    // face → handle: busy-poll, consumed in place (zero-copy).
    face.send_bytes(Bytes::from_static(b"back")).await.unwrap();
    let n = loop {
        if let Some(n) = handle.try_recv_with(|s| s.len()) {
            break n;
        }
        std::hint::spin_loop();
    };
    assert_eq!(n, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_with_zero_copy_produce() {
    use std::time::Duration;
    let name = format!("{}-swith", test_name());
    let face = SpscFace::create(FaceId(51), &name).unwrap();
    let handle = SpscHandle::connect(&name).unwrap();

    // Producer writes the payload directly into the a2e slot — no source
    // buffer, no memcpy.
    handle
        .send_with(5, |slot| slot.copy_from_slice(b"hello"))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(&got[..], b"hello");

    // e2a direction: produce in place, consume in place (fully zero-copy).
    face.send_with(3, |slot| {
        slot[0] = 1;
        slot[1] = 2;
        slot[2] = 3;
    })
    .await
    .unwrap();
    let v = tokio::time::timeout(Duration::from_secs(2), handle.recv_with(|s| s.to_vec()))
        .await
        .expect("timed out")
        .expect("closed");
    assert_eq!(v, vec![1, 2, 3]);
}

#[test]
fn anon_region_names_do_not_collide() {
    // Two anonymous regions are independent (distinct mappings), and neither
    // lingers in the namespace (created O_EXCL + unlinked).
    let (r1, _f1) = ShmRegion::create_anon(4096).unwrap();
    let (r2, _f2) = ShmRegion::create_anon(4096).unwrap();
    unsafe {
        (r1.as_ptr() as *mut u32).write_unaligned(11);
        (r2.as_ptr() as *mut u32).write_unaligned(22);
        assert_eq!((r1.as_ptr() as *const u32).read_unaligned(), 11);
        assert_eq!((r2.as_ptr() as *const u32).read_unaligned(), 22);
    }
}

/// Env var that turns [`bad_peer_helper_process`] into the misbehaving peer.
const BAD_PEER_ENV: &str = "NDN_SHM_TEST_BAD_PEER_SOCK";

/// Not a test of its own: when re-executed by
/// [`unauthorized_peer_does_not_lock_out_other_peers`] (env var set) this
/// process is the misbehaving peer — a *different* pid from the test process,
/// so a different credential. Its first `UNAUTH_PER_PEER_MAX` wrong-token
/// handshakes are answered (`Ok(false)`); once over its bound the producer
/// closes it without a handshake (`Err`).
#[test]
fn bad_peer_helper_process() {
    let Ok(path) = std::env::var(BAD_PEER_ENV) else {
        return;
    };
    let wrong = [0xAAu8; 32];
    let mut answered = 0u32;
    let mut cut_off = 0u32;
    for _ in 0..24 {
        let Ok(mut s) = std::os::unix::net::UnixStream::connect(&path) else {
            cut_off += 1;
            continue;
        };
        match mutual_auth_client(&mut s, &wrong) {
            Ok(false) => answered += 1,
            Ok(true) => panic!("wrong token authenticated"),
            Err(_) => cut_off += 1,
        }
    }
    println!("bad-peer-done answered={answered} cut_off={cut_off}");
}

/// One local process hammering the control socket with a wrong token must not
/// stop the producer serving *other* processes (it used to give up after 16
/// unauthorized connections, so any local process knowing the path could deny
/// every later attach).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthorized_peer_does_not_lock_out_other_peers() {
    let token = mint_token().unwrap();
    let path = control_socket_path(&token);
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (_face, fds) = SpscFace::create_anon(FaceId(99)).unwrap();
    let serve = tokio::spawn(serve_fd_handoff(listener, token, fds));

    let sock = path.clone();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "spsc::tests::bad_peer_helper_process",
                "--nocapture",
            ])
            .env(BAD_PEER_ENV, sock)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "bad-peer helper failed: {stdout}");
    assert!(
        stdout.contains("bad-peer-done"),
        "bad-peer helper did not run: {stdout}"
    );

    // A different process (this one) still attaches.
    let p = path.clone();
    let attached = tokio::task::spawn_blocking(move || connect_fd_handoff(&p, &token))
        .await
        .unwrap();
    assert!(
        attached.is_ok(),
        "legitimate attach after another peer's bad connects failed: {:?}",
        attached.err()
    );
    serve.await.unwrap().unwrap();
    let _ = std::fs::remove_file(&path);
}

fn proc_peer(uid: u32, pid: i32) -> Peer {
    Peer::Process {
        uid,
        pid: Some(pid),
    }
}

/// Fail `peer` until it is refused; returns the refusal from the failure that tripped it.
fn trip(gate: &mut UnauthGate, peer: Peer, now: std::time::Instant) -> Refusal {
    for _ in 0..UNAUTH_PER_PEER_MAX - 1 {
        assert_eq!(gate.record_failure(peer, now), None, "tripped early");
    }
    gate.record_failure(peer, now)
        .expect("the failure that reaches the bound reports the refusal")
}

/// One peer over its bound is refused; another process (even of the same
/// uid), another uid, and the unidentified bucket are unaffected.
#[test]
fn unauth_gate_refuses_only_the_offending_peer() {
    let t0 = std::time::Instant::now();
    let mut gate = UnauthGate::new();
    let bad = proc_peer(1000, 4242);
    assert!(gate.admit(bad, t0).is_ok());
    let r = trip(&mut gate, bad, t0);
    assert_eq!(r.scope, Scope::Process(bad));
    assert_eq!(gate.admit(bad, t0).unwrap_err().scope, Scope::Process(bad));
    assert!(
        gate.admit(proc_peer(1000, 4243), t0).is_ok(),
        "same uid, other pid"
    );
    assert!(gate.admit(proc_peer(1001, 4242), t0).is_ok(), "other uid");
    assert!(gate.admit(Peer::Unidentified, t0).is_ok());
}

/// **F5 of the ring's security review.** On a socket only one uid can reach (a ring's, in a `0700`
/// directory) the uid is the legitimate population: sixty-four failed attempts by one same-uid
/// process must not lock out the owner's own forwarder and readers for the window. The ring's gate
/// counts a process and never a uid as a whole.
#[test]
fn a_ring_gate_never_bans_a_uid_for_what_a_process_of_it_did() {
    let t0 = std::time::Instant::now();
    let mut gate = UnauthGate::per_process_only();
    for i in 0..UNAUTH_PER_UID_MAX {
        gate.record_failure(proc_peer(1000, 100 + i as i32), t0);
    }
    assert!(
        gate.admit(proc_peer(1000, 999), t0).is_ok(),
        "a process of a uid whose other processes failed {UNAUTH_PER_UID_MAX} times is admitted: \
         {:?}",
        gate.admit(proc_peer(1000, 999), t0)
    );
    // Each process is still bounded for itself.
    let bad = proc_peer(1000, 4242);
    for _ in 0..UNAUTH_PER_PEER_MAX {
        gate.record_failure(bad, t0);
    }
    assert!(gate.admit(bad, t0).is_err());
    // The general gate still bounds the uid.
    let mut general = UnauthGate::new();
    for i in 0..UNAUTH_PER_UID_MAX {
        general.record_failure(proc_peer(1000, 100 + i as i32), t0);
    }
    assert!(general.admit(proc_peer(1000, 999), t0).is_err());
}

/// Forking to change pid keeps the uid counter: once the uid's total reaches
/// the larger bound, every process of that uid is refused, other uids not.
#[test]
fn unauth_gate_uid_bound_stops_pid_cycling() {
    let t0 = std::time::Instant::now();
    let mut gate = UnauthGate::new();
    let mut tripped = None;
    for i in 0..UNAUTH_PER_UID_MAX {
        // one failure per fresh pid: no per-process bound is ever reached
        let r = gate.record_failure(proc_peer(1000, 100 + i as i32), t0);
        if r.is_some() {
            tripped = r;
        }
    }
    assert_eq!(tripped.expect("uid bound reached").scope, Scope::Uid(1000));
    assert!(
        gate.admit(proc_peer(1000, 99_999), t0).is_err(),
        "a never-seen pid of the offending uid is refused"
    );
    assert!(gate.admit(proc_peer(1001, 100), t0).is_ok());
}

/// Peers whose credential cannot be read share one bucket with the
/// per-process bound; identified peers are not affected by it.
#[test]
fn unauth_gate_unidentified_peers_share_a_bounded_bucket() {
    let t0 = std::time::Instant::now();
    let mut gate = UnauthGate::new();
    trip(&mut gate, Peer::Unidentified, t0);
    assert_eq!(
        gate.admit(Peer::Unidentified, t0).unwrap_err().scope,
        Scope::Process(Peer::Unidentified)
    );
    assert!(gate.admit(proc_peer(1000, 1), t0).is_ok());
}

/// The counter table has a hard size bound however many distinct peers
/// fail, and eviction takes the oldest counter (a tripped peer whose window
/// is oldest is forgotten first; a recent one is kept).
#[test]
fn unauth_gate_table_stays_bounded_and_evicts_oldest() {
    let t0 = std::time::Instant::now();
    let mut gate = UnauthGate::new();
    let oldest = proc_peer(5, 1);
    trip(&mut gate, oldest, t0);
    let mut newest = oldest;
    for i in 0..(UNAUTH_TABLE_MAX as u32 * 3) {
        // distinct uid per peer so both its counters are new entries
        newest = proc_peer(10_000 + i, 1);
        gate.record_failure(
            newest,
            t0 + std::time::Duration::from_micros(1 + u64::from(i)),
        );
        assert!(
            gate.len() <= UNAUTH_TABLE_MAX,
            "table grew to {} (max {UNAUTH_TABLE_MAX})",
            gate.len()
        );
    }
    assert!(
        gate.admit(oldest, t0 + std::time::Duration::from_secs(1))
            .is_ok(),
        "the oldest counter was evicted"
    );
    // a peer tripped now is retained and refused
    let late = proc_peer(9, 9);
    let at = t0 + std::time::Duration::from_secs(2);
    trip(&mut gate, late, at);
    assert!(gate.admit(late, at).is_err());
    assert!(gate.len() <= UNAUTH_TABLE_MAX);
    let _ = newest;
}

/// A refused peer is served again once its window (from the first failure,
/// monotonic clock) has passed, and then has a fresh allowance.
#[test]
fn unauth_gate_serves_peer_again_after_window() {
    let t0 = std::time::Instant::now();
    let mut gate = UnauthGate::new();
    let peer = proc_peer(1000, 7);
    let later = t0 + std::time::Duration::from_secs(5);
    for _ in 0..UNAUTH_PER_PEER_MAX - 1 {
        gate.record_failure(peer, t0);
    }
    gate.record_failure(peer, later); // reaches the bound; does not extend the window
    let almost = t0 + UNAUTH_WINDOW - std::time::Duration::from_millis(1);
    let r = gate.admit(peer, almost).unwrap_err();
    assert_eq!(r.retry_in, std::time::Duration::from_millis(1));
    // knocking while refused doesn't move the window either
    assert!(gate.admit(peer, almost).is_err());
    let reopened = t0 + UNAUTH_WINDOW;
    assert!(gate.admit(peer, reopened).is_ok(), "window passed");
    // fresh allowance: one failure doesn't trip it again
    assert_eq!(gate.record_failure(peer, reopened), None);
    assert!(gate.admit(peer, reopened).is_ok());
}
