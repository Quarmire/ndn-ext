//! Custom SPSC shared-memory face (Unix, `spsc-shm` feature). One named
//! POSIX SHM region holds two lock-free SPSC ring buffers; named FIFOs
//! integrated with Tokio's epoll/kqueue drive wakeup.
//!
//! Layout:
//!
//! ```text
//! Cache line 0 (off   0–63):  magic u64 | capacity u32 | slot_size u32 | pad
//! Cache line 1 (off  64–127): a2e_tail AtomicU32   app writes, engine reads
//! Cache line 2 (off 128–191): a2e_head AtomicU32   engine writes, app reads
//! Cache line 3 (off 192–255): e2a_tail AtomicU32   engine writes, app reads
//! Cache line 4 (off 256–319): e2a_head AtomicU32   app writes, engine reads
//! Cache line 5 (off 320–383): a2e_parked AtomicU32 engine sets before sleeping on a2e
//! Cache line 6 (off 384–447): e2a_parked AtomicU32 app sets before sleeping on e2a
//! Cache line 7 (off 448–511): a2e_room_wait AtomicU32 app sets before waiting for room in a2e
//! Cache line 8 (off 512–575): e2a_room_wait AtomicU32 engine sets before waiting for room in e2a
//! Data block (off 576–N):     a2e ring (capacity × slot_stride bytes)
//! Data block (off N–end):     e2a ring (capacity × slot_stride bytes)
//!   slot_stride = 4 (length word) + slot_size (payload area)
//!   length word = flags u8 (top 8 bits, the user's) | length (low 24 bits)
//! ```
//!
//! A face made with **channel lanes** ([`SpscFace::create_anon_channel_with`]) has two more ring
//! pairs of its own, each in a region of its own (its own memfd and wake pipes, the same layout
//! as above): the stream lane and the datagram lane, handed over with the NDN rings' descriptors
//! ([`CHANNEL_FDS`] in all). Word 16 of cache line 0 of the main region is the app's
//! `channel_open` flag (an engine without lanes leaves it zero). The app's datagram frames ride
//! the NDN a2e ring; every other channel frame is on a lane, as a record toward the app (marker,
//! ingress face id, frame; [`CHANNEL_RECORD_HEAD`]) and as the frame itself toward the engine.
//!
//! Wakeup protocol: producer loads `parked` with `SeqCst` after the ring
//! push; consumer stores `parked` with `SeqCst` before its second ring
//! check. The total order prevents the producer from missing a sleeping
//! consumer.
//!
//! **Room protocol** (R14): a producer that finds its ring full spins `ROOM_SPIN_ITERS` looks, then
//! stores `room_wait` (`SeqCst`), looks again, and awaits its **room pipe**, whose write end only
//! the consumer holds. After each pop that finds a record the consumer loads `room_wait`
//! (`Relaxed`, no fence on the success path) and, if it is set, clears it and writes one octet; a
//! pop that finds the ring empty does the same behind a `SeqCst` fence. A wake a `Relaxed` load
//! missed is caught at the consumer's **next pop** (or when it drains the ring to empty), never
//! lost, and there is no timeout. A consumer that stops reading with records still in its ring
//! can leave the producer parked while slots are free until that next pop (liveness only: the
//! producer is waiting for a reader that is not reading).
//! Several producers of one end may wait at once, and one octet answers them all: the waiter that
//! reads it wakes the others in the process (`RoomPipe`), since the pipe itself reports no edge
//! once the octet is gone.
//! The pipe also reports the consumer's death the moment its process ends (EOF), which ends the
//! wait with a named error. There is **no timing rule**: a stall is back pressure, and a caller
//! that must not wait past a deadline drops the wait (cancel-safe: a dropped wait wrote nothing
//! and leaves at worst a stale `room_wait`, one spurious octet) or uses a non-blocking push.
use portable_atomic::AtomicU64;
use std::ffi::CString;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::Bytes;

use ndn_transport::{FaceError, FaceId, FaceKind, FaceTrust, SideClass, SideRefused, Transport};

use crate::ShmError;

mod handle;
mod handoff;
mod region;

pub use handle::{SharedBuffer, SharedBufferReader, SpscHandle};
pub use handoff::{
    HANDSHAKE_TIMEOUT, ShmToken, connect_fd_handoff, control_socket_path, mint_token,
    mutual_auth_client, mutual_auth_server, recv_fds, send_fds, serve_fd_handoff,
    serve_fd_handoff_loop,
};
#[cfg(test)]
use handoff::{
    Peer, Refusal, Scope, UNAUTH_PER_PEER_MAX, UNAUTH_PER_UID_MAX, UNAUTH_TABLE_MAX, UNAUTH_WINDOW,
    UnauthGate, mark_cloexec,
};
use region::*;

/// The region's first 8 octets: `b"NDN_SHM"` and, in the low octet, the layout version
/// ([`LAYOUT`]). A header layout change (offsets, `HEADER_SIZE`) bumps [`LAYOUT`], so two
/// builds of different layouts refuse each other ([`check_magic`]) instead of reading slots at
/// the wrong offsets. Layout 0 is the header before the room words (448 octets); layout 1 adds
/// `room_wait` at 448 and 512 (576 octets).
const LAYOUT: u8 = 1;
const MAGIC: u64 = 0x4E44_4E5F_5348_4D00 | LAYOUT as u64;

/// Whether `magic` is this build's: [`ShmError::LayoutSkew`] for a ring of another layout
/// (update the older side), [`ShmError::InvalidMagic`] for anything else.
fn check_magic(magic: u64) -> Result<(), ShmError> {
    if magic == MAGIC {
        Ok(())
    } else if magic & !0xFF == MAGIC & !0xFF {
        Err(ShmError::LayoutSkew {
            found: magic as u8,
            ours: LAYOUT,
        })
    } else {
        Err(ShmError::InvalidMagic)
    }
}

/// Default slots per ring.
pub const DEFAULT_CAPACITY: u32 = 256;

/// Default slot payload size: [`MAX_FRAME_SIZE`](ndn_transport::tlv_codec::MAX_FRAME_SIZE), the
/// longest packet the app's unix socket carries, so a ring carries every packet that socket
/// does and an app's plane never decides what reaches the forwarder (a packet past it is refused
/// as [`PacketTooLarge`](crate::ShmError::PacketTooLarge), as the socket refuses it). A ring
/// pair is 32 MiB of address space; a slot's pages are backed only as far as packets reach into
/// it, so a face that carries short packets holds little more memory than with short slots.
/// Larger segments negotiate via the `faces/create` `mtu` parameter.
pub const DEFAULT_SLOT_SIZE: u32 = ndn_transport::tlv_codec::MAX_FRAME_SIZE as u32;

/// Target per-face SHM ring budget; capacity scales inversely with slot
/// size so large-slot faces don't blow up memory.
const SHM_BUDGET: usize = 2 * DEFAULT_CAPACITY as usize * slot_stride(DEFAULT_SLOT_SIZE);

/// NDN Data wire overhead above raw content (TLV headers + name + signature).
pub const SHM_SLOT_OVERHEAD: usize = 16 * 1024;

/// Slot size for Data packets with up to `mtu` content bytes, rounded up to
/// the next 64-byte cache line.
pub fn slot_size_for_mtu(mtu: usize) -> u32 {
    let raw = mtu.saturating_add(SHM_SLOT_OVERHEAD);
    let aligned = raw.div_ceil(64) * 64;
    aligned.min(u32::MAX as usize) as u32
}

/// Ring capacity that keeps total ring memory within `SHM_BUDGET`;
/// returns at least 16.
pub fn capacity_for_slot(slot_size: u32) -> u32 {
    let stride = slot_stride(slot_size);
    let cap = SHM_BUDGET / (2 * stride);
    (cap as u32).max(16)
}

const OFF_A2E_TAIL: usize = 64;
const OFF_A2E_HEAD: usize = 128;
const OFF_E2A_TAIL: usize = 192;
const OFF_E2A_HEAD: usize = 256;
const OFF_A2E_PARKED: usize = 320;
const OFF_E2A_PARKED: usize = 384;
const OFF_A2E_ROOM_WAIT: usize = 448;
const OFF_E2A_ROOM_WAIT: usize = 512;
const HEADER_SIZE: usize = 576;

/// The low 24 bits of a slot's length word: the record's length. A slot is at most this long.
pub const RECORD_LEN_MAX: u32 = 0x00FF_FFFF;
/// Where the 8 user flag bits sit in a slot's length word.
const FLAGS_SHIFT: u32 = 24;

/// A slot's length word: the user's `flags` over the record's `len`.
fn len_word(len: usize, flags: u8) -> u32 {
    debug_assert!(len <= RECORD_LEN_MAX as usize);
    (u32::from(flags) << FLAGS_SHIFT) | len as u32
}

/// Where an app says it reads **channel frames**: one word of the first cache line of the main
/// region, after the magic, the capacity and the slot size. An engine that predates the channel
/// lanes leaves it zero and never reads it; a client that predates them never writes it, so the
/// engine of this build carries no channel frame to it (the lanes are for an app that opted in,
/// as the unix socket's hello is).
const OFF_CHANNEL_OPEN: usize = 16;

/// The octets a channel record carries before the frame, on a lane toward the app: the marker
/// (`0x00`, so a record is never mistaken for an NDN packet) and the id of the face the frame
/// arrived over at the forwarder (8 octets, big-endian; `u64::MAX` when none), as the unix
/// socket's side record carries it (channel.md §14.9).
pub const CHANNEL_RECORD_HEAD: usize = 9;

/// Slots of the **datagram lane** (toward the app), and the slot size: a frame is at most
/// `DATAGRAM_LANE_SLOT - CHANNEL_RECORD_HEAD` octets, 8,951, which holds the 1,200-octet
/// datagram frames a node sends to a forwarder it cannot see the sinks of (channel.md §14.10).
/// The lane holds at most 512 frames (4.4 MiB of address space, and the octets of the frames it
/// holds in memory); past it the forwarder drops a datagram frame for this face and counts it.
pub const DATAGRAM_LANE_CAPACITY: u32 = 512;
/// See [`DATAGRAM_LANE_CAPACITY`].
pub const DATAGRAM_LANE_SLOT: u32 = 8960;

/// Slots of the **stream lane** (each direction) and its slot size: a stream frame is at most
/// 128 KiB, so a message of 64 KiB is one frame, and the lane holds at most
/// `STREAM_LANE_CAPACITY` of them, 4 MiB, the bound of a QUIC link's stream inbox
/// (channel.md §14.4).
pub const STREAM_LANE_CAPACITY: u32 = 32;
/// See [`STREAM_LANE_CAPACITY`].
pub const STREAM_LANE_SLOT: u32 = (128 * 1024 + CHANNEL_RECORD_HEAD) as u32;

/// Descriptors handed over for one ring pair ([`SpscFace::create_anon_with`]), in the order
/// `[region, a2e_write, e2a_read, a2e_room_read, e2a_room_write]`: the one sealed memfd that holds
/// both rings, the engine's wake pipe (the app writes), the app's wake pipe (the app reads), the
/// app's room pipe (the app reads) and the engine's room pipe (the app writes).
pub const RING_FDS: usize = 5;

/// Descriptors handed over for a face made with channel lanes ([`SpscFace::create_anon_channel_with`]):
/// the [`RING_FDS`] of the NDN ring pair, then the stream lane's, then the datagram lane's.
pub const CHANNEL_FDS: usize = 3 * RING_FDS;

/// The head of the record that carries a frame from `ingress` on a lane toward the app.
fn channel_record_head(ingress: FaceId) -> [u8; CHANNEL_RECORD_HEAD] {
    let mut head = [0u8; CHANNEL_RECORD_HEAD];
    head[1..].copy_from_slice(&ingress.0.to_be_bytes());
    head
}

/// The frame a channel record carries, and the id of the face it arrived over at the forwarder;
/// `None` for a record that is not one (shorter than its head, or without the marker at its
/// start and at the start of its frame).
pub fn parse_channel_record(record: &Bytes) -> Option<(FaceId, Bytes)> {
    let marker = ndn_transport::SIDE_MARKER;
    if record.len() <= CHANNEL_RECORD_HEAD
        || record[0] != marker
        || record[CHANNEL_RECORD_HEAD] != marker
    {
        return None;
    }
    let ingress = u64::from_be_bytes(record[1..CHANNEL_RECORD_HEAD].try_into().ok()?);
    Some((FaceId(ingress), record.slice(CHANNEL_RECORD_HEAD..)))
}

fn set_nonblock_cloexec(fd: RawFd) -> Result<(), ShmError> {
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl == -1 || libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) == -1 {
            return Err(ShmError::Io(std::io::Error::last_os_error()));
        }
        let fdfl = libc::fcntl(fd, libc::F_GETFD);
        if fdfl == -1 || libc::fcntl(fd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC) == -1 {
            return Err(ShmError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// An anonymous wakeup pipe `(read_end, write_end)`, both non-blocking +
/// close-on-exec. Replaces the named-FIFO wakeup for fd-passed faces. On Linux and
/// Android `pipe2(O_CLOEXEC | O_NONBLOCK)` sets both flags in the call, so a thread that
/// forks and executes at the same moment never hands a child a room pipe's write end (the
/// peer's death would then never show as EOF). Elsewhere (macOS) `pipe` + `fcntl`, which
/// leaves that window open.
fn anon_pipe() -> Result<(OwnedFd, OwnedFd), ShmError> {
    let mut fds = [0 as RawFd; 2];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let made = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let made = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if made == -1 {
        return Err(ShmError::Io(std::io::Error::last_os_error()));
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        set_nonblock_cloexec(r.as_raw_fd())?;
        set_nonblock_cloexec(w.as_raw_fd())?;
    }
    Ok((r, w))
}

/// `O_RDWR` avoids the blocking-open problem where `open` blocks until the
/// other end has also opened the FIFO.
fn open_fifo_rdwr(path: &std::path::Path) -> Result<std::os::unix::io::OwnedFd, ShmError> {
    use std::os::unix::io::{FromRawFd, OwnedFd};
    let cpath = CString::new(path.to_str().unwrap_or("")).map_err(|_| ShmError::InvalidName)?;
    let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    if fd == -1 {
        return Err(ShmError::Io(std::io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The interest of a wake descriptor registered for both directions.
const READ_WRITE: tokio::io::Interest =
    tokio::io::Interest::READABLE.add(tokio::io::Interest::WRITABLE);

/// Register `fd` with the current runtime. Panics outside one.
#[track_caller]
fn async_fd(
    fd: OwnedFd,
    interest: tokio::io::Interest,
) -> std::io::Result<tokio::io::unix::AsyncFd<OwnedFd>> {
    // SAFETY: the `AsyncFd` owns the open descriptor, and nothing in this crate replaces or
    // closes it before the `AsyncFd` is dropped.
    Ok(unsafe { tokio::io::unix::AsyncFd::register_with_interest(fd, interest)? })
}

async fn pipe_await(
    rx: &tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>,
) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    loop {
        let mut guard = rx.readable().await?;
        let mut buf = [0u8; 64];
        let fd = rx.get_ref().as_raw_fd();
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        guard.clear_ready();
        if n > 0 {
            return Ok(());
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "SHM wakeup pipe closed (peer died)",
            ));
        }
        if n == -1 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::WouldBlock {
                return Err(err);
            }
        }
    }
}

/// Ignores `EAGAIN` — a full pipe buffer means the consumer is already
/// being woken.
fn pipe_write(tx: &std::os::unix::io::OwnedFd) {
    use std::os::unix::io::AsRawFd;
    let b = [1u8];
    unsafe {
        libc::write(tx.as_raw_fd(), b.as_ptr() as *const libc::c_void, 1);
    }
}

/// Engine-side SPSC SHM face.
pub struct SpscFace {
    id: FaceId,
    shm: ShmRegion,
    capacity: u32,
    slot_size: u32,
    a2e_off: usize,
    e2a_off: usize,
    a2e_rx: tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>,
    e2a_tx: std::os::unix::io::OwnedFd,
    /// The app's room pipe, written when this end finds the a2e ring empty while the app waits
    /// for room in it ([`signal_room`]).
    a2e_room_tx: OwnedFd,
    /// This end's room pipe, awaited when the e2a ring is full ([`await_room`]); only the app
    /// holds its write end, so its EOF is the app's death.
    e2a_room_rx: RoomPipe,
    /// Held for the length of one push into the e2a ring. The ring has one
    /// producer in law, but the sender task (`send_bytes`) and any number of
    /// forwarder reader tasks (`forward_side`) all push on this face, so a push
    /// is exclusive. A push copies at most one slot under it and never waits.
    tx: std::sync::Mutex<()>,
    // Empty for an anonymous (fd-passed) face: it has no named FIFOs to unlink —
    // its wake and room pipes are anonymous pipes handed over the control socket.
    fifo_paths: Vec<PathBuf>,
    /// Why the face was closed on a ring it could not believe: the peer wrote a cursor no
    /// correct peer writes (see [`RingCorrupt`]). Set once; `recv_bytes` answers
    /// [`FaceError::Closed`] from then on, which ends the forwarder's reader for the face.
    corrupt: std::sync::OnceLock<String>,
    /// The channel lanes: the rings that carry this face's channel frames beside the NDN
    /// rings, so that a channel frame never waits behind an NDN packet nor an NDN packet behind
    /// a channel frame. `None` for a face made without them (`create`, `create_anon_with`):
    /// it carries no channel frame.
    lanes: Option<Box<ChannelLanes>>,
    /// Packets handed out, so a hot ring yields to the runtime every [`POPS_PER_YIELD`].
    pops: AtomicU32,
}

/// The engine's end of a face's channel lanes: one ring pair each, made as a face of its own
/// that is never added to the engine (it has its own region and wake pipes).
///
/// - **stream**: both directions carry stream-class frames. A frame toward the app is a record
///   (marker, ingress, frame), one slot, and a full ring is what makes the engine wait
///   ([`SideTable::stream_room`]-style, channel.md §14.4); a frame from the app is the frame
///   itself, read by the engine's stream lane ([`Transport::recv_side_stream`]), which waits for
///   room at the sinks before it routes the frame, so a full a2e ring is what makes the app's
///   `send_stream` wait.
/// - **datagram**: only its engine-to-app ring is used. The datagram frames of the app ride the
///   NDN a2e ring, where the face's reader peels them by their marker as it does on the unix
///   socket, and never wait.
struct ChannelLanes {
    stream: SpscFace,
    datagram: SpscFace,
}

impl SpscFace {
    pub fn create(id: FaceId, name: &str) -> Result<Self, ShmError> {
        Self::create_with(id, name, DEFAULT_CAPACITY, DEFAULT_SLOT_SIZE)
    }

    /// Slot size scales for Data packets with up to `mtu` content bytes.
    pub fn create_for_mtu(id: FaceId, name: &str, mtu: usize) -> Result<Self, ShmError> {
        let ss = slot_size_for_mtu(mtu);
        Self::create_with(id, name, capacity_for_slot(ss), ss)
    }

    pub fn create_with(
        id: FaceId,
        name: &str,
        capacity: u32,
        slot_size: u32,
    ) -> Result<Self, ShmError> {
        validate_geometry(capacity, slot_size)?;
        let size = shm_total_size(capacity, slot_size);
        let shm = ShmRegion::create(&posix_shm_name(name), size)?;
        unsafe {
            shm.write_header(capacity, slot_size);
        }

        let a2e_off = a2e_ring_offset();
        let e2a_off = e2a_ring_offset(capacity, slot_size);

        let paths = fifo_paths(name);
        for p in &paths {
            let _ = std::fs::remove_file(p);
            let cp = CString::new(p.to_str().unwrap_or("")).map_err(|_| ShmError::InvalidName)?;
            if unsafe { libc::mkfifo(cp.as_ptr(), 0o600) } == -1 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
        }
        let [a2e_path, e2a_path, a2e_room_path, e2a_room_path] = &paths;

        let a2e_rx = async_fd(open_fifo_rdwr(a2e_path)?, READ_WRITE)?;
        let e2a_tx = open_fifo_rdwr(e2a_path)?;
        let a2e_room_tx = open_fifo_rdwr(a2e_room_path)?;
        let e2a_room_rx = RoomPipe::new(open_fifo_rdwr(e2a_room_path)?)?;

        Ok(SpscFace {
            id,
            shm,
            capacity,
            slot_size,
            a2e_off,
            e2a_off,
            a2e_rx,
            e2a_tx,
            a2e_room_tx,
            e2a_room_rx,
            tx: std::sync::Mutex::new(()),
            fifo_paths: paths.into(),
            corrupt: std::sync::OnceLock::new(),
            lanes: None,
            pops: AtomicU32::new(0),
        })
    }

    /// Create an **anonymous, capability-scoped** face: an fd-only SHM region
    /// (`ShmRegion::create_anon`, one sealed memfd holding both rings) + two anonymous wake
    /// pipes and two room pipes — **no named SHM object, no named FIFOs**, so nothing appears in
    /// any shared namespace. Returns the engine-side face plus the [`RING_FDS`] fds to hand the
    /// peer via [`send_fds`], in the fixed order
    /// **`[region, a2e_write, e2a_read, a2e_room_read, e2a_room_write]`**; the peer rebuilds with
    /// [`SpscHandle::from_fds`]. This is the G11 capability-scoped data plane: the fds *are* the
    /// capability. Each pipe's write end is held by one side only, so either side's death ends
    /// the other's waits at once.
    pub fn create_anon_with(
        id: FaceId,
        capacity: u32,
        slot_size: u32,
    ) -> Result<(Self, [OwnedFd; RING_FDS]), ShmError> {
        validate_geometry(capacity, slot_size)?;
        let size = shm_total_size(capacity, slot_size);
        let (shm, region_fd) = ShmRegion::create_anon(size)?;
        unsafe {
            shm.write_header(capacity, slot_size);
        }
        let a2e_off = a2e_ring_offset();
        let e2a_off = e2a_ring_offset(capacity, slot_size);

        // a2e wakeup: face reads, peer writes. e2a wakeup: face writes, peer reads.
        // a2e room: face writes, peer reads. e2a room: face reads, peer writes. Each pipe's
        // write end is held by one side only, so the reader of a pipe sees EOF when it dies.
        let (a2e_r, a2e_w) = anon_pipe()?;
        let (e2a_r, e2a_w) = anon_pipe()?;
        let (a2e_room_r, a2e_room_w) = anon_pipe()?;
        let (e2a_room_r, e2a_room_w) = anon_pipe()?;
        let a2e_rx = async_fd(a2e_r, READ_WRITE)?;
        let e2a_room_rx = RoomPipe::new(e2a_room_r)?;

        let face = SpscFace {
            id,
            shm,
            capacity,
            slot_size,
            a2e_off,
            e2a_off,
            a2e_rx,
            e2a_tx: e2a_w,
            a2e_room_tx: a2e_room_w,
            e2a_room_rx,
            tx: std::sync::Mutex::new(()),
            fifo_paths: Vec::new(),
            corrupt: std::sync::OnceLock::new(),
            lanes: None,
            pops: AtomicU32::new(0),
        };
        Ok((face, [region_fd, a2e_w, e2a_r, a2e_room_r, e2a_room_w]))
    }

    /// Anonymous face with the default ring geometry. See [`create_anon_with`].
    ///
    /// [`create_anon_with`]: Self::create_anon_with
    pub fn create_anon(id: FaceId) -> Result<(Self, [OwnedFd; RING_FDS]), ShmError> {
        Self::create_anon_with(id, DEFAULT_CAPACITY, DEFAULT_SLOT_SIZE)
    }

    /// Anonymous face whose slot size carries Data with up to `mtu` content
    /// bytes (the capability-scoped counterpart of [`create_for_mtu`]).
    ///
    /// [`create_for_mtu`]: Self::create_for_mtu
    pub fn create_anon_for_mtu(
        id: FaceId,
        mtu: usize,
    ) -> Result<(Self, [OwnedFd; RING_FDS]), ShmError> {
        let ss = slot_size_for_mtu(mtu);
        Self::create_anon_with(id, capacity_for_slot(ss), ss)
    }

    /// An anonymous face **with its channel lanes**: the NDN ring pair of
    /// [`create_anon_with`](Self::create_anon_with) and the two lanes that carry channel frames
    /// (the stream lane, [`STREAM_LANE_CAPACITY`] slots of [`STREAM_LANE_SLOT`], and the
    /// datagram lane, [`DATAGRAM_LANE_CAPACITY`] slots of [`DATAGRAM_LANE_SLOT`]), channel.md
    /// §14.9. Returns the face and the [`CHANNEL_FDS`] descriptors to hand the peer: the
    /// [`RING_FDS`] of the NDN rings, then the stream lane's, then the datagram lane's, each in
    /// the order of [`create_anon_with`](Self::create_anon_with); the peer rebuilds with
    /// [`SpscHandle::from_channel_fds`]. The face carries no channel frame until the peer says it
    /// reads them ([`SpscHandle::open_channel`]).
    pub fn create_anon_channel_with(
        id: FaceId,
        capacity: u32,
        slot_size: u32,
    ) -> Result<(Self, [OwnedFd; CHANNEL_FDS]), ShmError> {
        let (mut face, main) = Self::create_anon_with(id, capacity, slot_size)?;
        let (stream, s) = Self::create_anon_with(id, STREAM_LANE_CAPACITY, STREAM_LANE_SLOT)?;
        let (datagram, d) = Self::create_anon_with(id, DATAGRAM_LANE_CAPACITY, DATAGRAM_LANE_SLOT)?;
        face.lanes = Some(Box::new(ChannelLanes { stream, datagram }));
        let mut all = main.into_iter().chain(s).chain(d);
        let fds: [OwnedFd; CHANNEL_FDS] = std::array::from_fn(|_| all.next().expect("15 fds"));
        Ok((face, fds))
    }

    /// [`create_anon_channel_with`](Self::create_anon_channel_with) with the default ring
    /// geometry.
    pub fn create_anon_channel(id: FaceId) -> Result<(Self, [OwnedFd; CHANNEL_FDS]), ShmError> {
        Self::create_anon_channel_with(id, DEFAULT_CAPACITY, DEFAULT_SLOT_SIZE)
    }

    /// [`create_anon_channel_with`](Self::create_anon_channel_with) with the NDN rings sized
    /// for Data with up to `mtu` content bytes, as [`create_anon_for_mtu`](Self::create_anon_for_mtu).
    pub fn create_anon_channel_for_mtu(
        id: FaceId,
        mtu: usize,
    ) -> Result<(Self, [OwnedFd; CHANNEL_FDS]), ShmError> {
        let ss = slot_size_for_mtu(mtu);
        Self::create_anon_channel_with(id, capacity_for_slot(ss), ss)
    }

    /// The a2e ring's next record and its user flags. The face is closed (`Err(Closed)`, from
    /// then on) when the peer has written a cursor no correct peer writes: the reason is kept
    /// ([`closed_reason`](Self::closed_reason)) and logged once. An empty ring answers an app
    /// that waits for room ([`signal_room`]).
    fn pop_a2e(&self) -> Result<Option<(Bytes, u8)>, FaceError> {
        self.check_ring()?;
        let popped = unsafe {
            ring_pop(
                self.shm.as_ptr(),
                self.a2e_off,
                OFF_A2E_TAIL,
                OFF_A2E_HEAD,
                self.capacity,
                self.slot_size,
            )
        }
        .map_err(|c| self.close_corrupt(c))?;
        self.a2e_room(popped.is_some());
        Ok(popped)
    }

    /// Answer an app that may wait for room in the a2e ring: after a pop that `found` a record
    /// ([`room_hint`]), or that found the ring empty ([`signal_room`]).
    fn a2e_room(&self, found: bool) {
        // SAFETY: the word is inside the header every region has.
        let word = unsafe { word_at(self.shm.as_ptr(), OFF_A2E_ROOM_WAIT) };
        if found {
            room_hint(word, &self.a2e_room_tx);
        } else {
            signal_room(word, &self.a2e_room_tx);
        }
    }

    /// In-place twin of [`pop_a2e`](Self::pop_a2e): `f` is called, once, only when a
    /// packet was there. A record with a user flag set is no NDN packet: the face closes,
    /// saying so, and `f` is not called ([`ndn_record`](Self::ndn_record)'s rule).
    fn peek_consume_a2e<R, F: FnOnce(&[u8]) -> R>(
        &self,
        f: &mut Option<F>,
    ) -> Result<Option<R>, FaceError> {
        self.check_ring()?;
        let out = unsafe {
            ring_peek_consume(
                self.shm.as_ptr(),
                self.a2e_off,
                OFF_A2E_TAIL,
                OFF_A2E_HEAD,
                self.capacity,
                self.slot_size,
                true,
                f,
            )
        }
        .map_err(|c| self.close_corrupt(c))?;
        match out {
            None => {
                self.a2e_room(false);
                Ok(None)
            }
            Some(Ok(r)) => {
                self.a2e_room(true);
                Ok(Some(r))
            }
            Some(Err(flags)) => Err(self.close_flagged(flags)),
        }
    }

    /// `Err(Closed)` once the ring was found corrupt.
    fn check_ring(&self) -> Result<(), FaceError> {
        if self.corrupt.get().is_some() {
            Err(FaceError::Closed)
        } else {
            Ok(())
        }
    }

    /// Close the face for a ring the peer corrupted: keep the reason, log it once.
    fn close_corrupt(&self, c: RingCorrupt) -> FaceError {
        self.close_with(c.to_string())
    }

    /// Close the face for `reason`: keep it, log it once.
    fn close_with(&self, reason: String) -> FaceError {
        if self.corrupt.set(reason.clone()).is_ok() {
            tracing::error!(face = %self.id, "shm face closed: {reason}");
        }
        FaceError::Closed
    }

    /// The e2a ring is full for good when the peer wrote its read cursor out of range
    /// (the write cursor is ours): close the face rather than wait for room that never
    /// comes. The look is under the push lock: pushes by other threads move the write cursor,
    /// and a read cursor read before them set against a write cursor read after them shows
    /// more unread slots than the ring holds, an honest peer's ring called corrupt. Under the
    /// lock the write cursor is still and the read cursor can only trail it.
    fn check_e2a(&self) -> Result<(), FaceError> {
        if self.closed_reason().is_some() {
            return Err(FaceError::Closed);
        }
        let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let tail = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_E2A_TAIL) as *mut u32) };
        let head = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_E2A_HEAD) as *mut u32) };
        let (h, t) = (head.load(Ordering::Acquire), tail.load(Ordering::Relaxed));
        ring_unread(h, t, self.capacity)
            .map(|_| ())
            .map_err(|c| self.close_corrupt(c))
    }

    /// Why the face closed itself, if it did: the peer corrupted the ring, or ended while this
    /// end waited for room (the text says which and what to do). `None` while the ring is sound.
    pub fn closed_reason(&self) -> Option<&str> {
        self.corrupt.get().map(String::as_str)
    }

    /// Yield to the runtime on every [`POPS_PER_YIELD`]-th receive, so a peer that keeps the
    /// ring full cannot hold a worker thread: a reader loop that awaits nothing else has no
    /// other point at which to give it up. Awaited **before** the receive pops anything, never
    /// between a pop and its return: a receive dropped at this yield took no record (cancel
    /// safety).
    async fn relax(&self) {
        if self.pops.fetch_add(1, Ordering::Relaxed) % POPS_PER_YIELD == POPS_PER_YIELD - 1 {
            tokio::task::yield_now().await;
        }
    }

    /// **Non-blocking, zero-syscall receive** — the busy-poll low-latency path.
    /// Returns the next packet if one is waiting, else `None` (the caller spins).
    /// A tight `loop { if let Some(p) = face.try_recv() {…} else { spin_loop() } }`
    /// hits the shared-memory round-trip floor (~hundreds of ns) at the cost of a
    /// busy core; use [`recv_bytes`](Self::recv_bytes) (spin-then-park) when CPU
    /// efficiency matters more than the last microsecond. `None` for ever once the face
    /// closed itself ([`closed_reason`](Self::closed_reason)).
    pub fn try_recv(&self) -> Option<Bytes> {
        let rec = self.pop_a2e().ok().flatten()?;
        self.ndn_record(rec).ok()
    }

    /// An NDN packet of the a2e ring: a record with any user flag set is no packet the
    /// forwarder knows, so the face closes, saying so (flags are for [`recv_flagged`](Self::recv_flagged)).
    fn ndn_record(&self, (pkt, flags): (Bytes, u8)) -> Result<Bytes, FaceError> {
        if flags != 0 {
            return Err(self.close_flagged(flags));
        }
        Ok(pkt)
    }

    /// Close the face for a record with user `flags` on the NDN path.
    fn close_flagged(&self, flags: u8) -> FaceError {
        self.close_with(format!(
            "the app wrote a record with user flags {flags:#04x} on a face that carries NDN \
             packets only; the face is closed. Send NDN packets with flags 0"
        ))
    }

    /// Non-blocking, zero-copy [`recv_with`](Self::recv_with): if a packet is
    /// waiting, consume it in place via `f`; else `None`. The busy-poll path with
    /// no slot→heap copy. A flagged record closes the face, as in `recv_with`.
    pub fn try_recv_with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let mut f = Some(f);
        self.peek_consume_a2e(&mut f).ok().flatten()
    }

    /// Wait for a free slot in the e2a ring ([`await_room`]): until the app reads, the caller
    /// drops the wait, or the app's process ends, which closes the face with the reason. A ring
    /// whose read cursor the app wrote out of range closes it too. No timing rule.
    async fn wait_room_e2a(&self) -> Result<(), FaceError> {
        self.check_e2a()?;
        // SAFETY: the word is inside the header every region has.
        let word = unsafe { word_at(self.shm.as_ptr(), OFF_E2A_ROOM_WAIT) };
        match await_room(word, &self.e2a_room_rx, || self.has_room_e2a()).await {
            Ok(()) => Ok(()),
            Err(RoomEnd::PeerGone) => Err(self.close_with(
                "the app at the other end of this shared-memory face ended (its room pipe closed) \
                 while the forwarder waited for room to send to it; the face is closed, and the \
                 app reconnects when it restarts"
                    .to_owned(),
            )),
            Err(RoomEnd::Io(e)) => Err(FaceError::Io(e)),
        }
    }

    /// **Zero-copy send** to the e2a ring (increment 4): reserve a slot and write
    /// `len` bytes into it **in place** via `f` — serialize/encode straight into
    /// shared memory, no intermediate buffer or memcpy (the producer mirror of
    /// [`recv_with`](Self::recv_with)). Waits for room as [`send_bytes`](Self::send_bytes).
    pub async fn send_with(&self, len: usize, f: impl FnOnce(&mut [u8])) -> Result<(), FaceError> {
        if len > self.slot_size as usize {
            return Err(FaceError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "payload exceeds SHM slot size",
            )));
        }
        let mut f = Some(f);
        loop {
            // The commit reads the peer-writable read cursor itself: a slot is filled only when
            // the commit takes it, and a refused commit (the ring full, or a hostile peer that
            // moved its cursor back) waits for room and tries again; nothing is dropped.
            let committed = {
                let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
                unsafe {
                    ring_reserve_commit(
                        self.shm.as_ptr(),
                        self.e2a_off,
                        OFF_E2A_TAIL,
                        OFF_E2A_HEAD,
                        self.capacity,
                        self.slot_size,
                        len,
                        0,
                        |slot| (f.take().expect("a fill closure is called once"))(slot),
                    )
                }
            };
            if committed {
                break;
            }
            self.wait_room_e2a().await?;
        }
        self.wake_e2a();
        Ok(())
    }

    /// Whether the e2a ring has a free slot now: the read [`try_push_e2a`](Self::try_push_e2a)
    /// makes first. The consumer only frees slots, so a slot seen free stays free until this
    /// side pushes.
    fn has_room_e2a(&self) -> bool {
        let tail = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_E2A_TAIL) as *mut u32) };
        let head = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_E2A_HEAD) as *mut u32) };
        let t = tail.load(Ordering::Relaxed);
        let h = head.load(Ordering::Acquire);
        t.wrapping_sub(h) < self.capacity
    }

    fn try_push_e2a(&self, data: &[u8], flags: u8) -> bool {
        let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            ring_push(
                self.shm.as_ptr(),
                self.e2a_off,
                OFF_E2A_TAIL,
                OFF_E2A_HEAD,
                self.capacity,
                self.slot_size,
                data,
                flags,
            )
        }
    }

    fn try_push_batch_e2a(&self, pkts: &[&[u8]]) -> usize {
        let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            ring_push_batch(
                self.shm.as_ptr(),
                self.e2a_off,
                OFF_E2A_TAIL,
                OFF_E2A_HEAD,
                self.capacity,
                self.slot_size,
                pkts,
            )
        }
    }

    /// Push every packet under one tail advance.
    pub async fn send_batch(&self, pkts: &[Bytes]) -> Result<(), FaceError> {
        if pkts.is_empty() {
            return Ok(());
        }
        for pkt in pkts {
            if pkt.len() > self.slot_size as usize {
                return Err(FaceError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "packet exceeds SHM slot size",
                )));
            }
        }
        let views: Vec<&[u8]> = pkts.iter().map(|p| p.as_ref()).collect();
        let mut start = 0usize;
        while start < views.len() {
            let pushed = self.try_push_batch_e2a(&views[start..]);
            if pushed == 0 {
                self.wait_room_e2a().await?;
                continue;
            }
            start += pushed;
            self.wake_e2a();
        }
        Ok(())
    }

    /// Send one record with the user's `flags` (the top 8 bits of the slot's length word) to the
    /// e2a ring, **waiting for room** for as long as the app does not read: until it reads, the
    /// caller drops the wait (cancel-safe: nothing is written), or the app's process ends
    /// (`Closed`, with [`closed_reason`](Self::closed_reason)). A record over the slot size is
    /// refused `Io(InvalidInput)`.
    pub async fn send_flagged(&self, record: &[u8], flags: u8) -> Result<(), FaceError> {
        loop {
            if self.try_send_flagged(record, flags)? {
                return Ok(());
            }
            self.wait_room_e2a().await?;
        }
    }

    /// [`send_flagged`](Self::send_flagged) without waiting: `Ok(false)` when the ring is full.
    pub fn try_send_flagged(&self, record: &[u8], flags: u8) -> Result<bool, FaceError> {
        if record.len() > self.slot_size as usize {
            return Err(FaceError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "record exceeds SHM slot size",
            )));
        }
        if self.try_push_e2a(record, flags) {
            self.wake_e2a();
            return Ok(true);
        }
        self.check_e2a()?;
        Ok(false)
    }

    /// The next record of the a2e ring with its user flags, waiting for one (spin, then park).
    /// `Closed` when the app's process ended or it corrupted the ring.
    ///
    /// **Cancel safe:** a record popped is returned in the same poll; every await (the
    /// periodic yield, the park) comes before a pop, so dropping the future (a `select!`
    /// branch that lost) never loses a record.
    pub async fn recv_flagged(&self) -> Result<(Bytes, u8), FaceError> {
        let parked =
            unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_A2E_PARKED) as *mut u32) };
        self.relax().await;
        loop {
            if let Some(rec) = self.pop_a2e()? {
                return Ok(rec);
            }
            for _ in 0..SPIN_ITERS {
                std::hint::spin_loop();
                if let Some(rec) = self.pop_a2e()? {
                    return Ok(rec);
                }
            }
            // SeqCst orders this against the app's ring push so the wakeup
            // is never missed.
            parked.store(1, Ordering::SeqCst);
            // Recheck: catches pushes between the first check and the flag store.
            if let Some(rec) = self.pop_a2e()? {
                parked.store(0, Ordering::Relaxed);
                return Ok(rec);
            }
            pipe_await(&self.a2e_rx)
                .await
                .map_err(|_| FaceError::Closed)?;
            parked.store(0, Ordering::Relaxed);
        }
    }

    /// [`recv_flagged`](Self::recv_flagged) without waiting: `None` when the ring is empty (or
    /// the face closed itself).
    pub fn try_recv_flagged(&self) -> Option<(Bytes, u8)> {
        self.pop_a2e().ok().flatten()
    }
}

impl SpscFace {
    /// The refusals every side call shares: not a side frame, or longer than `max`.
    fn check_frame(frame: &[u8], max: usize) -> Result<(), SideRefused> {
        if frame.first() != Some(&ndn_transport::SIDE_MARKER) {
            return Err(SideRefused::Malformed);
        }
        if frame.len() > max {
            return Err(SideRefused::TooLarge {
                size: frame.len(),
                max,
            });
        }
        Ok(())
    }

    /// Whether the app said it reads channel frames, on a face that has the lanes for them.
    fn channel_open(&self) -> bool {
        self.lanes.is_some() && {
            // SAFETY: the word is inside the header every region has; the peer writes it.
            let open =
                unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_CHANNEL_OPEN) as *mut u32) };
            open.load(Ordering::Acquire) != 0
        }
    }

    /// The longest datagram frame the face carries each way: a slot of the NDN ring (the app's
    /// frames) and of the datagram lane (the engine's), less the record head.
    fn datagram_frame_max(&self) -> usize {
        match &self.lanes {
            Some(l) => (self.slot_size.min(l.datagram.slot_size) as usize)
                .saturating_sub(CHANNEL_RECORD_HEAD),
            None => 0,
        }
    }

    /// The lane a frame of `class` toward the app goes through and the longest frame it takes:
    /// `NotCarried` until the app opened the lanes (and always for a face made without them).
    fn lane_for(&self, class: SideClass) -> Result<(&SpscFace, usize), SideRefused> {
        let lanes = self
            .lanes
            .as_deref()
            .filter(|_| self.channel_open())
            .ok_or(SideRefused::NotCarried)?;
        Ok(match class {
            SideClass::Datagram => (&lanes.datagram, self.datagram_frame_max()),
            SideClass::Stream => (
                &lanes.stream,
                (lanes.stream.slot_size as usize).saturating_sub(CHANNEL_RECORD_HEAD),
            ),
        })
    }

    /// Push `head` then `frame` as one slot of the e2a ring if a slot is free, and wake a reader
    /// parked on it; `false` when the ring is full. The push is exclusive (the engine's reader
    /// tasks of every face that routes here push on this face), copies at most one slot and
    /// never waits.
    fn try_push_record(&self, head: &[u8], frame: &[u8]) -> bool {
        let len = head.len() + frame.len();
        debug_assert!(len <= self.slot_size as usize);
        let pushed = {
            let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: the lock makes this the only producer; `len` fits a slot (callers check).
            unsafe {
                ring_reserve_commit(
                    self.shm.as_ptr(),
                    self.e2a_off,
                    OFF_E2A_TAIL,
                    OFF_E2A_HEAD,
                    self.capacity,
                    self.slot_size,
                    len,
                    0,
                    |slot| {
                        slot[..head.len()].copy_from_slice(head);
                        slot[head.len()..].copy_from_slice(frame);
                    },
                )
            }
        };
        if pushed {
            self.wake_e2a();
        }
        pushed
    }

    /// Wake the reader of the e2a ring if it parked. The `SeqCst` fence orders the tail store
    /// before the look at `parked`, as in [`SpscHandle::wake_a2e`].
    fn wake_e2a(&self) {
        let parked =
            unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_E2A_PARKED) as *mut u32) };
        std::sync::atomic::fence(Ordering::SeqCst);
        if parked.load(Ordering::SeqCst) != 0 {
            pipe_write(&self.e2a_tx);
        }
    }
}

impl SpscFace {
    /// **Zero-copy receive** from the a2e ring: wait for a packet, then run `f`
    /// on the payload **borrowed in place** in the shared slot (no
    /// `Bytes`/`memcpy`), returning `f`'s result. Same spin→park→FIFO-wakeup
    /// wait as [`recv_bytes`](Self::recv_bytes), but for a consumer that
    /// processes-and-discards within `f` (renderer / digest / streaming sink).
    /// Use `recv_bytes` when the bytes must be *retained* past `f`. A record with a user flag
    /// set closes the face, saying so, as on every NDN receive path
    /// ([`recv_flagged`](Self::recv_flagged) is for flagged records).
    ///
    /// **Cancel safe** as [`recv_flagged`](Self::recv_flagged): every await comes before a pop.
    pub async fn recv_with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R, FaceError> {
        let parked =
            unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_A2E_PARKED) as *mut u32) };
        let mut f = Some(f);
        self.relax().await;
        loop {
            if let Some(out) = self.peek_consume_a2e(&mut f)? {
                return Ok(out);
            }
            for _ in 0..SPIN_ITERS {
                std::hint::spin_loop();
                if let Some(out) = self.peek_consume_a2e(&mut f)? {
                    return Ok(out);
                }
            }
            parked.store(1, Ordering::SeqCst);
            if let Some(out) = self.peek_consume_a2e(&mut f)? {
                parked.store(0, Ordering::Relaxed);
                return Ok(out);
            }
            pipe_await(&self.a2e_rx)
                .await
                .map_err(|_| FaceError::Closed)?;
            parked.store(0, Ordering::Relaxed);
        }
    }
}

impl Drop for SpscFace {
    fn drop(&mut self) {
        for p in &self.fifo_paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Transport for SpscFace {
    fn id(&self) -> FaceId {
        self.id
    }
    fn kind(&self) -> FaceKind {
        FaceKind::Shm
    }

    /// The far end of a shared-memory ring is a program of this host that
    /// opened the segment: the region is created owner-only (`0o600`) or
    /// anonymous and capability-scoped, so only a process of the owning user
    /// (or one handed the capability) can attach.
    fn trust(&self) -> FaceTrust {
        FaceTrust::Program
    }

    /// MTU is baked into the slot size at create time; the ring layout
    /// cannot change without re-mapping the segment.
    fn set_send_mtu(&self, _mtu: Option<u64>) -> Result<Option<u64>, ndn_transport::MtuError> {
        Err(ndn_transport::MtuError::Immutable)
    }

    /// SHM faces live for the lifetime of the shared segment; persistency
    /// is intrinsic, not a setting.
    fn set_persistency(
        &self,
        _persistency: ndn_transport::FacePersistency,
    ) -> Result<(), ndn_transport::PersistencyError> {
        Err(ndn_transport::PersistencyError::Immutable)
    }

    /// The longest **datagram** frame this face carries toward the app, and `0` until the app
    /// said it reads channel frames ([`SpscHandle::open_channel`]), and for a face made without
    /// lanes: a face that carries nothing is no sink and no source of a route (channel.md §14.2,
    /// `NotCarried`). The stream class has its own, larger slot ([`STREAM_LANE_SLOT`]); the
    /// forwarder sizes datagram frames by this number, which a stream frame is not bound by.
    fn side_frame_max(&self) -> usize {
        if self.channel_open() {
            self.datagram_frame_max()
        } else {
            0
        }
    }

    /// Both classes, once the app opened the lanes: the stream lane is an ordered, reliable ring.
    fn side_carries(&self, _class: SideClass) -> bool {
        self.channel_open()
    }

    /// A push toward the app on the lane of `class`, **waiting for a free slot**: the ring is
    /// reliable and ordered, so a sender that may wait does, and a stream frame waits for as
    /// long as the app does not read (the forwarder's own sends do not use this call; the
    /// side table hands frames to [`forward_side_from`](Self::forward_side_from) and never
    /// waits). Refuses `NotCarried` before the app opened the lanes, a frame without the marker
    /// [`Malformed`](SideRefused::Malformed) (an NDN packet never takes the side path) and one
    /// over the lane's slot [`TooLarge`](SideRefused::TooLarge).
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        let (lane, max) = self.lane_for(class)?;
        Self::check_frame(&frame, max)?;
        if lane.closed_reason().is_some() {
            return Err(SideRefused::Closed);
        }
        let head = channel_record_head(FaceId::INVALID);
        loop {
            if lane.try_push_record(&head, &frame) {
                return Ok(());
            }
            lane.wait_room_e2a()
                .await
                .map_err(|_| SideRefused::Closed)?;
        }
    }

    /// [`forward_side_from`](Self::forward_side_from) with no ingress (`u64::MAX`).
    fn forward_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.forward_side_from(frame, class, FaceId::INVALID)
    }

    /// The non-blocking hand-over for a forwarder that must not stall its reader: a push into
    /// the lane of `class` toward the app, as a record that says which face the frame arrived
    /// over, if a slot is free, else [`Full`](SideRefused::Full) at once (the caller counts the
    /// frame lost, as for any sink). A reader parked on the lane is woken. The datagram class
    /// and the stream class are different rings, so a full stream lane never refuses a datagram
    /// frame nor the reverse, and neither touches the NDN ring.
    fn forward_side_from(
        &self,
        frame: Bytes,
        class: SideClass,
        ingress: FaceId,
    ) -> Result<(), SideRefused> {
        let (lane, max) = self.lane_for(class)?;
        Self::check_frame(&frame, max)?;
        if lane.closed_reason().is_some() {
            return Err(SideRefused::Closed);
        }
        if lane.try_push_record(&channel_record_head(ingress), &frame) {
            return Ok(());
        }
        lane.check_e2a().map_err(|_| SideRefused::Closed)?;
        Err(SideRefused::Full)
    }

    /// Whether the lane of `class` toward the app has a free slot: what `forward_side_from` reads
    /// first. A lane the app has not opened, or one already closed/corrupted (which refuses
    /// `Closed`, not `Full`), has nothing to wait for.
    fn side_room(&self, class: SideClass) -> bool {
        match self.lane_for(class) {
            Ok((lane, _)) => lane.closed_reason().is_some() || lane.has_room_e2a(),
            Err(_) => true,
        }
    }

    /// [`side_room`](Self::side_room) for this frame, with the refusals `forward_side_from`
    /// makes first: a frame it refuses another way (an NDN packet, one over the lane's slot, or a
    /// closed lane) is no frame to wait for a free slot for, since waiting would end in the same
    /// refusal, later. A slot takes any frame that fits it, so a free slot is room.
    fn side_room_for(&self, frame: &[u8], class: SideClass) -> bool {
        match self.lane_for(class) {
            Ok((lane, max)) => {
                lane.closed_reason().is_some()
                    || Self::check_frame(frame, max).is_err()
                    || lane.has_room_e2a()
            }
            Err(_) => true,
        }
    }

    /// Event-driven wait for room in the channel lane toward the app via its `RoomPipe`.
    /// Cancel-safe (delegates to `await_room`).
    async fn side_room_ready(&self, class: SideClass, needed: usize) -> Option<()> {
        let Ok((lane, max)) = self.lane_for(class) else {
            return Some(());
        };
        if needed > max || lane.closed_reason().is_some() {
            return Some(());
        }
        let _ = lane.wait_room_e2a().await;
        Some(())
    }

    /// The stream lane is read apart from the NDN ring: the forwarder holds a stream frame
    /// until every sink of its route has room for it without ever holding an NDN packet back
    /// (channel.md §14.4).
    fn side_stream_lane(&self) -> bool {
        self.lanes.is_some()
    }

    /// The next frame the app wrote to the stream lane, in order. While the engine's lane waits
    /// for room at a sink it reads no more, the ring fills, and the app's `send_stream` waits:
    /// the back pressure of a stream.
    async fn recv_side_stream(&self) -> Result<Bytes, FaceError> {
        match &self.lanes {
            Some(lanes) => lanes.stream.recv_bytes().await,
            None => std::future::pending().await,
        }
    }

    /// The next packet of the a2e ring. A peer that corrupts the ring's cursors, or writes a
    /// record with user flags, closes the face (`Err(Closed)`, the reason in
    /// [`closed_reason`](SpscFace::closed_reason)); a peer that keeps the ring full does not hold
    /// the thread: every `POPS_PER_YIELD`-th packet yields to the runtime.
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        let rec = self.recv_flagged().await?;
        self.ndn_record(rec)
    }

    /// Waits for room while the app does not read (no timing rule): until it reads, the caller
    /// drops the send, or the app's process ends (`Closed`, with the reason).
    async fn send_bytes(&self, pkt: Bytes) -> Result<(), FaceError> {
        self.send_flagged(&pkt, 0).await
    }

    /// Push a whole batch under one push lock, one atomic tail advance, and one wakeup.
    async fn send_batch(&self, wires: &[Bytes]) -> Result<(), FaceError> {
        SpscFace::send_batch(self, wires).await
    }
}

/// The channel lanes' tests, a child module of this one: they reach the lanes themselves.
#[cfg(test)]
#[path = "spsc_channel_tests.rs"]
mod channel_tests;

#[cfg(test)]
mod tests;
