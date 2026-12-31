//! Hardening tests for [`SpscFace`] and its fd-handoff control socket.
//!
//! Migrated from `ring_hardening.rs` when broadcast rings were removed:
//! - peer-corrupted ring cursors, region truncation, and big-ring starvation;
//! - `serve_fd_handoff` / `connect_fd_handoff` resilience against silent, probing, or
//!   disconnecting peers and unresponsive listeners.

#![cfg(unix)]
#![allow(unsafe_code)]

use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_face_shm::{
    ShmFace as SpscFace, ShmToken, connect_fd_handoff, control_socket_path, mint_token,
    mutual_auth_client, serve_fd_handoff, serve_fd_handoff_loop,
};
use ndn_transport::{FaceError, FaceId, Transport};

const OFF_A2E_TAIL: usize = 64;
const OFF_E2A_HEAD: usize = 256;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn size_of_fd(fd: RawFd) -> usize {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
    st.st_size as usize
}

/// Map the whole region of a face as the application end does, read-write.
fn map_region(fd: RawFd) -> *mut u8 {
    let size = size_of_fd(fd);
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED);
    p as *mut u8
}

fn word(base: *mut u8, off: usize) -> &'static AtomicU32 {
    unsafe { AtomicU32::from_ptr(base.add(off) as *mut u32) }
}

/// Bind a fresh control socket for `token` and start `serve_fd_handoff` for a new face.
fn start_handoff(
    id: FaceId,
) -> (
    SpscFace,
    ShmToken,
    std::path::PathBuf,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let token = mint_token().unwrap();
    let path = control_socket_path(&token);
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (face, fds) = SpscFace::create_anon(id).unwrap();
    let serve = tokio::spawn(serve_fd_handoff(listener, token, fds));
    (face, token, path, serve)
}

type MintedFaces = Arc<std::sync::Mutex<Vec<SpscFace>>>;

/// Bind a fresh control socket for `token` and start multi-peer `serve_fd_handoff_loop`,
/// recording every minted engine-side `SpscFace` in order.
fn start_handoff_loop(
    base_id: u64,
) -> (
    MintedFaces,
    ShmToken,
    std::path::PathBuf,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let token = mint_token().unwrap();
    let path = control_socket_path(&token);
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let minted: Arc<std::sync::Mutex<Vec<SpscFace>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&minted);
    let mut next_id = base_id;
    let serve = tokio::spawn(serve_fd_handoff_loop(listener, token, move || {
        let id = FaceId(next_id);
        next_id += 1;
        let (face, fds) =
            SpscFace::create_anon(id).map_err(|e| std::io::Error::other(e.to_string()))?;
        sink.lock().unwrap().push(face);
        Ok(fds)
    }));
    (minted, token, path, serve)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_writes_an_out_of_range_tail_closes_the_face_with_a_reason() {
    let (face, fds) = SpscFace::create_anon_with(FaceId(5), 16, 256).unwrap();
    let [region, ..] = fds;
    let base = map_region(region.as_raw_fd());

    // The head is 0; a tail 2^31 ahead is 2^31 unread slots in a ring of 16.
    word(base, OFF_A2E_TAIL).store(0x8000_0000, Ordering::Release);

    let got = tokio::time::timeout(Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("recv_bytes must return, not pop garbage for ever");
    assert!(
        matches!(got, Err(FaceError::Closed)),
        "a write cursor 2^31 ahead of the read cursor must close the face, got {:?}",
        got.map(|b| b.len())
    );
    let why = face
        .closed_reason()
        .expect("a face closed on a corrupt ring says why");
    assert!(
        why.contains("write cursor") && why.contains("restart the peer"),
        "the reason must name the cursors and say what to do, got: {why}"
    );
    // And it stays closed.
    assert!(matches!(face.recv_bytes().await, Err(FaceError::Closed)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_writes_an_out_of_range_read_cursor_closes_the_face_instead_of_waiting_for_room()
 {
    let (face, fds) = SpscFace::create_anon_with(FaceId(6), 16, 256).unwrap();
    let [region, ..] = fds;
    let base = map_region(region.as_raw_fd());

    // The application's read cursor of the engine's ring, set far from anything it could be.
    word(base, OFF_E2A_HEAD).store(0xFFFF_0000, Ordering::Release);

    let sent = tokio::time::timeout(
        Duration::from_secs(2),
        face.send_bytes(Bytes::from_static(b"\x05\x01\x00")),
    )
    .await
    .expect("send_bytes must fail, not wait for room that never comes");
    assert!(
        matches!(sent, Err(FaceError::Closed)),
        "a read cursor out of range must close the face, got {sent:?}"
    );
    assert!(face.closed_reason().is_some());
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_cannot_truncate_the_region_of_a_face() {
    let (_face, fds) = SpscFace::create_anon_with(FaceId(7), 16, 256).unwrap();
    let [region, ..] = fds;
    let r = unsafe { libc::ftruncate(region.as_raw_fd(), 0) };
    assert!(
        r == -1 && errno() == libc::EPERM,
        "ftruncate(0) of the region fd a peer holds must be refused with EPERM (sealed against \
         shrinking: the engine would fault on its next access), got {r} (errno {})",
        errno()
    );
}

/// A ring the peer has filled — within its bounds, so nothing is corrupt — holds the reader for as
/// many packets as it has slots, with nothing in between to await. A reader task must give the
/// thread up long before that, so the tasks beside it run.
#[tokio::test(flavor = "current_thread")]
async fn a_peer_that_fills_a_big_ring_does_not_hold_the_thread_of_the_reader_for_all_of_it() {
    const SLOTS: u32 = 1 << 16;
    let (face, fds) = SpscFace::create_anon_with(FaceId(8), SLOTS, 8).unwrap();
    let [region, ..] = fds;
    let base = map_region(region.as_raw_fd());
    word(base, OFF_A2E_TAIL).store(SLOTS, Ordering::Release);

    let popped = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counted = Arc::clone(&popped);
    let reader = tokio::spawn(async move {
        while face.recv_bytes().await.is_ok() {
            counted.fetch_add(1, Ordering::Relaxed);
        }
    });
    // A task that can only run when the reader gives the thread up: it reports how many packets
    // the reader had handed out by then.
    let seen = Arc::clone(&popped);
    let beside = tokio::spawn(async move { seen.load(Ordering::Relaxed) });
    let before_beside = beside.await.unwrap();
    reader.abort();
    assert!(
        before_beside < 1000,
        "a task beside the reader ran only after the reader had popped {before_beside} of the \
         {SLOTS} packets in the ring: it held the thread for all of them"
    );
}

// ---------------------------------------------------------------------------------------------
// Control socket hardening: a peer without the key cannot wedge the handoff, and a failure with
// one connection never ends it.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_sends_nothing_does_not_keep_a_later_attach_from_being_served() {
    let (face, token, path, serve) = start_handoff(FaceId(10));
    // Connects to the control path and says nothing, for as long as the test runs.
    let _silent = std::os::unix::net::UnixStream::connect(&path).unwrap();

    let p = path.clone();
    let handle = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || connect_fd_handoff(&p, &token)),
    )
    .await
    .expect("an attach must be served while a silent peer holds a connection")
    .unwrap()
    .expect("the attach succeeds");

    serve.await.unwrap().unwrap();
    face.send_bytes(Bytes::from_static(b"hello")).await.unwrap();
    assert_eq!(
        handle.recv_bytes().await.unwrap(),
        Bytes::from_static(b"hello")
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_authenticates_and_leaves_does_not_end_the_serve_loop() {
    let (minted, token, path, serve) = start_handoff_loop(110);
    for _ in 0..5 {
        let p = path.clone();
        tokio::task::spawn_blocking(move || {
            if let Ok(mut s) = std::os::unix::net::UnixStream::connect(&p) {
                let _ = mutual_auth_client(&mut s, &token);
            }
            // Drops without taking the fds.
        })
        .await
        .unwrap();
    }

    let p = path.clone();
    let handle = tokio::task::spawn_blocking(move || connect_fd_handoff(&p, &token))
        .await
        .unwrap()
        .expect("a legitimate attach after peers that authenticated and left");
    let face = minted.lock().unwrap().pop().expect("honest peer's face");
    face.send_bytes(Bytes::from_static(b"after-leave"))
        .await
        .unwrap();
    assert_eq!(
        handle.recv_bytes().await.unwrap(),
        Bytes::from_static(b"after-leave")
    );
    serve.abort();
    let _ = std::fs::remove_file(&path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_probe_connecting_and_closing_is_not_counted_as_an_unauthorized_attempt() {
    let (face, token, path, serve) = start_handoff(FaceId(12));
    // More probes than the per-peer bound of unauthorized connections (16): each connects,
    // half-closes its write side without sending any octet, and waits for the server to finish
    // classifying it as `Auth::Probe` so every probe actually exercises `settle()` without
    // tripping the concurrent-handshakes-per-UID cap (`HANDSHAKES_PER_UID_MAX = 8`).
    for _ in 0..24 {
        let p = path.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Read as _;
            let mut s = std::os::unix::net::UnixStream::connect(&p).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut buf = [0u8; 1];
            let _ = s.read(&mut buf);
        })
        .await
        .unwrap();
    }

    let p = path.clone();
    let handle = tokio::task::spawn_blocking(move || connect_fd_handoff(&p, &token))
        .await
        .unwrap()
        .expect("a legitimate attach is served after the probes");
    serve.await.unwrap().unwrap();
    face.send_bytes(Bytes::from_static(b"after-probes"))
        .await
        .unwrap();
    assert_eq!(
        handle.recv_bytes().await.unwrap(),
        Bytes::from_static(b"after-probes")
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_to_a_socket_that_never_answers_fails_saying_so() {
    let token = mint_token().unwrap();
    let path = control_socket_path(&token);
    let _ = std::fs::remove_file(&path);
    // A squatter: bound at the path, never accepts.
    let _squatter = std::os::unix::net::UnixListener::bind(&path).unwrap();

    let started = std::time::Instant::now();
    let p = path.clone();
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || connect_fd_handoff(&p, &token)),
    )
    .await
    .expect("an attach to a silent owner must fail within its handshake deadline, not hang")
    .unwrap();
    let Err(e) = r else {
        panic!("a socket that never answers handed out a face")
    };
    let text = e.to_string();
    assert!(
        text.contains("did not answer"),
        "the refusal must say the owner did not answer, got: {text}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "and within the deadline: {:?}",
        started.elapsed()
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_authenticates_and_then_says_nothing_does_not_hold_up_an_honest_attach() {
    let (minted, token, path, serve) = start_handoff_loop(130);
    let p = path.clone();
    let silent = tokio::task::spawn_blocking(move || {
        let mut s = std::os::unix::net::UnixStream::connect(&p).unwrap();
        assert!(mutual_auth_client(&mut s, &token).unwrap());
        s // holds the socket open without reading the fds
    })
    .await
    .unwrap();

    // While `silent` keeps its authenticated socket open without reading the fds, a second
    // honest peer must still attach promptly on the multi-peer serve loop and pass traffic.
    let started = std::time::Instant::now();
    let p2 = path.clone();
    let handle = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || connect_fd_handoff(&p2, &token)),
    )
    .await
    .expect("an honest attach must succeed while a silent authenticated peer holds its socket")
    .unwrap()
    .expect("the honest attach succeeds");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "served in {:?}",
        started.elapsed()
    );
    let face = minted.lock().unwrap().pop().expect("honest peer's face");
    face.send_bytes(Bytes::from_static(b"after-silent"))
        .await
        .unwrap();
    assert_eq!(
        handle.recv_bytes().await.unwrap(),
        Bytes::from_static(b"after-silent")
    );
    serve.abort();
    drop(silent);
    let _ = std::fs::remove_file(&path);
}
