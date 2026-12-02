// ===========================================================================
// Broadcast ring (sealed, lossy SPMC) — one producer, N read-only consumers, each
// with its own cursor; a consumer that falls behind by more than the ring capacity
// is *lapped* (DropOld) and never blocks the producer or its peers. The SHM
// transport for fan-out live streams (NDF Spark, the channel ring carrier): the
// producer is the sole writer of the data region (kernel-RO to consumers — integrity
// + origin without a per-frame signature), and each consumer owns one slot in a shared
// registry where it writes only its own parked flag. Validated shape: iceoryx2
// safe-overflow, Aeron positions, LMAX Disruptor, Kafka consumer offsets.
//
// Two regions:
//   * DATA (producer RW, consumers RO): magic | capacity | slot_size | tail (u64
//     absolute publish count) | pubseq (u64, the ring's publish counter: the writer's
//     own, bumped by every publish) | slots. Each slot = seq:u64 | len:u32 | payload.
//     `seq` is the absolute sequence of the frame in that slot, written *after* the
//     payload (Release) and read on both sides (Acquire) as a **seqlock**: a reader
//     copies under it and rejects a frame the producer overwrote mid-read. Because
//     the producer never blocks (lossy), zero-copy borrows are unsound here — the
//     reader copies into its own buffer.
//   * REG, one per reader (RW to that reader, RO to the writer): a header (magic |
//     max_consumers | idx | the frame the reader starts at) and one entry of one cache line
//     (parked u32 @0 | parked_at u64 @16; the stream lane's words and the relay slot's: `stream_lane.rs`,
//     `relay_words.rs`). The reader writes only its own entry in its own
//     page; the writer maps the page read-only to read `parked` and `parked_at`. No reader has
//     the fd of another's page, so one reader can neither write another's `parked` word nor
//     corrupt the header a later attach reads.
//   Every region is a memfd sealed against shrinking and growing, so no peer can make the
//   writer's or another reader's mapping fault; the DATA region is also sealed against writes
//   through any fd, so no reader — of any uid — can write the ring.
//
// **The wake (SHAPES-RING §3.1).** One eventfd for the whole ring, written by the producer and
// **never read by anyone**: its counter stays non-zero and each `write(2)` is a new edge for every
// epoll that watches it (tokio's, edge-triggered), so one write wakes every parked reader. A
// reader parks by storing the publish counter it has seen in `parked_at`, then `parked = 1`
// (SeqCst), looking at the lane once more and only then waiting for an edge. The producer, after
// storing the tail and bumping the publish counter, fences (SeqCst) and scans the readers'
// `parked` words: it writes the eventfd **only if a parked reader parked at or after the last
// frame it announced** (`parked_at >= notified_upto`); a reader that parked before the last write
// has its edge coming, and frames published meanwhile write nothing. So the producer makes at most
// one `write(2)` per *wave of parkings*, never one per parked reader per frame (the pipe it used
// to write per reader cost 10–17× at four readers: channel.md §13.12 item 19b). The per-reader
// pipe stays for one thing: the writer learns a reader left (no reader on the pipe), a reader
// learns the writer left (EOF); nothing is ever written to it.
// ===========================================================================

use portable_atomic::AtomicU64;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};
use std::time::Duration;
use tokio::time::Instant;

use crate::ShmError;

use super::{
    Bounded, Handoff, SPIN_ITERS, ShmRegion, ShmToken, check_peer_seals, client_session,
    fstat_at_least, recv_fds_by, send_fds, set_nonblock_cloexec,
};

#[path = "stream_lane.rs"]
mod stream_lane;
use stream_lane::{BCAST_HDR_S_START, PenaltyHistory, RoomRx, mono_ns, s_size};
pub use stream_lane::{
    RING_HOLD_FRESH, RING_HOLD_MAX, RING_LOSSY_BASE, RING_LOSSY_MAX, RING_MAX_READERS,
    RING_READMIT_WITHIN, RING_RELAY_HOLD_MAX, RING_WATCHDOG, RingRole, RingTiming,
    STREAM_FRAME_MAX, STREAM_SLOT_SIZE, STREAM_SLOTS, StreamGap, StreamItem, StreamRefusal,
};

#[path = "relay_words.rs"]
mod relay_words;

/// The owner's refusal of a second relay: the one text a client recognises as a kind of its own
/// (`RingError::RelaySlotTaken`), so that no caller reads the owner's words.
pub(crate) const RELAY_SLOT_TAKEN: &str = "the ring's relay slot is taken by another forwarder: one \
     forwarder per ring carries it to links; stop the other, or attach as an audience reader";

const BCAST_MAGIC: u64 = 0x4E44_4E5F_4243_5354; // b"NDN_BCST"
const BCAST_OFF_TAIL: usize = 64; // in DATA (own cache line)
const BCAST_OFF_PUBSEQ: usize = 72; // in DATA, beside the tail: the writer's publish counter
const BCAST_DATA_HEADER: usize = 128; // slots start here in DATA
const BCAST_SLOT_HDR: usize = 16; // seq:u64 | len:u32 | pad, per slot
const BCAST_REG_HEADER: usize = 64; // the entry starts here in a reader's REG page
const BCAST_REG_STRIDE: usize = 64; // one cache line for the entry
const BCAST_OFF_PARKED: usize = 0; // within a REG entry: u32
const BCAST_OFF_PARKED_AT: usize = 16; // within a REG entry: u64, the publish counter seen at park
const BCAST_HDR_D_START: usize = 16; // in the REG header: the frame the reader starts at
const BCAST_WRITING: u64 = u64::MAX; // slot seq sentinel: producer is mid-write
const BCAST_MAX_MAP: usize = 512 * 1024 * 1024; // anti-SIGBUS clamp
/// The geometry a reader accepts from a ring's header, which its writer chose: a hostile writer
/// cannot make a reader spin through millions of slots or allocate a copy buffer the size of the
/// map. A ring of [`RING_FRAME_MAX`](crate::ring_carrier::RING_FRAME_MAX) frames (256 slots of just
/// over 1 MiB) is within both.
const BCAST_MAX_SLOTS: u32 = 1 << 16;
const BCAST_MAX_SLOT: u32 = 2 << 20;
/// The same for the stream lane's header.
const STREAM_MAX_SLOTS: u32 = 1 << 10;

/// Most slots one batch fills before its tail is stored (half the lane at the default geometry, so
/// a batch never laps itself).
const BATCH_SLOTS: usize = 128;

/// A reader that finds this many empty wakes in a row inside [`SPURIOUS_WINDOW`] stops trusting
/// the edge and polls (§3.3).
const SPURIOUS_WAKES: u32 = 64;
const SPURIOUS_WINDOW: Duration = Duration::from_millis(10);
/// How long a reader polls after the guard trips, and how often.
const POLL_FOR: Duration = Duration::from_millis(100);
const POLL_EVERY: Duration = Duration::from_millis(1);

/// The longest a parked reader waits for the wake edge before it looks anyway: a lost edge (a reader
/// that filled the eventfd's counter, a bug) costs this much latency, never liveness. A parked reader
/// of an idle ring wakes once a second, at no measurable cost.
const PARK_BACKSTOP: Duration = Duration::from_secs(1);

/// What woke a parked reader.
enum Woke {
    /// An edge on the ring's eventfd.
    Edge,
    /// The writer is gone (the liveness pipe closed, or the eventfd's registration failed).
    WriterGone,
    /// [`PARK_BACKSTOP`] passed with no edge.
    Backstop,
}

fn bcast_slot_stride(slot_size: u32) -> usize {
    (BCAST_SLOT_HDR + slot_size as usize).next_multiple_of(8)
}
pub(super) fn bcast_data_size(capacity: u32, slot_size: u32) -> usize {
    // Saturating: a header that asks for more than the address space is over every bound, not a
    // small number that wrapped.
    BCAST_DATA_HEADER
        .saturating_add((capacity as usize).saturating_mul(bcast_slot_stride(slot_size)))
}

/// Size of one reader's registry page: header + its one entry.
const BCAST_ENTRY_SIZE: usize = BCAST_REG_HEADER + BCAST_REG_STRIDE;

/// One reader as the writer holds it.
struct Consumer {
    idx: u32,
    role: RingRole,
    /// The reader's process (`SO_PEERCRED` at the attach), the key of its penalty history.
    pid: Option<i32>,
    /// The reader's registry page mapped **read-only**: the writer reads the reader's
    /// `parked` words here and can write nothing there. The reader maps the same page
    /// read-write; no other reader has a way to it.
    entry: ShmRegion,
    /// Write end of the reader's liveness pipe. Nothing is written to it: the reader's end
    /// closing is how the writer learns the slot is free.
    pipe: OwnedFd,
    /// The stream cursor the writer last saw (it never goes back, whatever the page says).
    last_cursor: u64,
    /// Time this reader has been the one the writer cannot write past, cumulatively; it decays at
    /// the same rate while the reader is not (the stream lane's demotion rule).
    blocked: Duration,
    /// The survey at which `blocked` was last brought up to date.
    last_seen: Option<Instant>,
    /// Whether the reader was the one the writer could not write past at its previous survey.
    blocking: bool,
    /// When the reader's penalty ends, while it is demoted.
    demoted: Option<Instant>,
}

impl Consumer {
    fn parked(&self) -> &AtomicU32 {
        let off = BCAST_REG_HEADER + BCAST_OFF_PARKED;
        unsafe { AtomicU32::from_ptr(self.entry.as_ptr().add(off) as *mut u32) }
    }
    fn parked_at(&self) -> u64 {
        let off = BCAST_REG_HEADER + BCAST_OFF_PARKED_AT;
        unsafe { AtomicU64::from_ptr(self.entry.as_ptr().add(off) as *mut u64) }
            .load(Ordering::Acquire)
    }
}

/// The two ends of a reader's liveness link: a connected unix stream socket pair, the reader's end
/// and the writer's. Nothing is written to it: the reader's end closing is how the writer learns the
/// place is free, and the writer's closing is how a reader learns the writer is gone. It is a socket,
/// not a pipe, because a process of the same user can reopen another process's pipe end through
/// `/proc/<pid>/fd/<n>` and hold it, so that a reader that died would keep its place for ever (and
/// the relay slot with it); a socket cannot be reopened that way.
fn liveness_pair() -> Result<(OwnedFd, OwnedFd), ShmError> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: socketpair fills the two descriptors it is given.
    let r = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
            fds.as_mut_ptr(),
        )
    };
    if r == -1 {
        return Err(ShmError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: two descriptors socketpair just returned, owned by no one else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Whether nothing holds the reader's end of the liveness link `w` any more: the reader that owned
/// it has gone (it dropped, or its process ended).
fn pipe_reader_gone(w: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: w.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    let r = unsafe { libc::poll(&mut p, 1, 0) };
    r > 0 && p.revents & (libc::POLLERR | libc::POLLHUP) != 0
}

/// An eventfd the ring's readers wait on: non-blocking, close-on-exec, counter zero.
fn new_eventfd() -> Result<OwnedFd, ShmError> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd == -1 {
        let e = std::io::Error::last_os_error();
        return Err(ShmError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "eventfd failed ({e}): a ring wakes its readers through an eventfd; this process \
                 is out of descriptors or its seccomp filter refuses eventfd2"
            ),
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// What the writer keeps under its one lock: the readers in place, the last frame announced and
/// the penalties.
struct Wstate {
    /// The readers in place. A reader that has left (its liveness pipe has no reader) is
    /// dropped from here when the next one registers or the readers are counted, and its index
    /// is free again.
    consumers: Vec<Consumer>,
    /// The publish counter at the last `write(2)` to the eventfd: a reader that parked before it
    /// has its edge coming.
    notified_upto: u64,
    /// Penalties by reader process.
    history: PenaltyHistory,
    /// The stream tail below which the writer knows every live reader has a slot: the lowest cursor
    /// it saw plus the lane's slots. Cursors only go up, so the frames below it need no look at the
    /// readers' pages (four cache lines other cores write); 0 forces the look. Set by
    /// the survey, cleared when a reader registers or is re-admitted.
    safe_until: u64,
}

/// Producer end of a broadcast ring. Writes frames into the data region (which it
/// alone can write) and serves each consumer a data fd that **cannot be written** by
/// anyone (sealed), a registry page of its **own**, a liveness pipe, the ring's wake eventfd and
/// its index.
pub struct BroadcastWriter {
    data: ShmRegion,     // read-write mapping (consumers map the same region read-only)
    data_ro_fd: OwnedFd, // the sealed data fd, cloned per consumer
    capacity: u32,
    slot_size: u32,
    max_consumers: u32,
    /// The stream lane's region: the writer's read-write mapping, and the sealed fd readers map.
    stream: ShmRegion,
    stream_ro_fd: OwnedFd,
    s_capacity: u32,
    s_slot_size: u32,
    /// The ring's wake: written once per wave of parkings, read by nobody.
    wake: OwnedFd,
    /// The room eventfd the writer's wait registers with (once there is a runtime) and readers
    /// write when they advance past the frame the writer waits for.
    room: OwnedFd,
    room_rx: RoomRx,
    timing: RingTiming,
    /// Held for one publish: the ring has one writer in law, but a face over it is called from
    /// the sender's task and from a forwarder's reader tasks at once, so the tail and the slot
    /// being filled are touched by one publisher at a time. It also holds the readers, so a
    /// publish takes one lock, not two.
    state: Mutex<Wstate>,
    /// Senders of the stream lane wait for room in the order they asked.
    stream_turn: tokio::sync::Mutex<()>,
    /// `write(2)` calls made to wake readers.
    wake_writes: AtomicU64,
    /// Readers demoted over the ring's life.
    demoted_total: AtomicU64,
    /// Stream frames published.
    stream_frames: AtomicU64,
    /// Wakes of the writer's wait that found it still blocked.
    room_spurious: AtomicU64,
    /// Whether one place is kept for the relay slot's forwarder: an audience reader is refused when
    /// it would take the last free one (a holder of the audience secret must not be able to fill
    /// every place and shut the forwarder out).
    relay_reserved: std::sync::atomic::AtomicBool,
    /// Times the relay slot was granted over the ring's life (the writer's own count: a new forwarder
    /// starts its words at zero, and a gate that compares them compares within one epoch).
    relay_slots: AtomicU64,
    /// Looks [`datagram_room`](Self::datagram_room) made at the relay's hold (each one a lock and a
    /// clock read), and the wakes among them that found it still held.
    dgram_looks: AtomicU64,
    dgram_spurious: AtomicU64,
}

impl BroadcastWriter {
    /// Create a broadcast ring sized for `capacity` slots of `slot_size` bytes and up
    /// to `max_consumers` readers **at a time**, with the clocks of §3.5. The producer holds the
    /// writable mapping of the data region; consumers are added later with
    /// [`register_consumer`](Self::register_consumer).
    pub fn create(capacity: u32, slot_size: u32, max_consumers: u32) -> Result<Self, ShmError> {
        Self::create_with(capacity, slot_size, max_consumers, RingTiming::default())
    }

    /// [`create`](Self::create) with the flow-control clocks given (a relay ring's writer
    /// uses [`RingTiming::relay_writer`]).
    pub fn create_with(
        capacity: u32,
        slot_size: u32,
        max_consumers: u32,
        timing: RingTiming,
    ) -> Result<Self, ShmError> {
        if capacity == 0 || slot_size == 0 || max_consumers == 0 {
            return Err(ShmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "broadcast ring: capacity/slot_size/max_consumers must be non-zero",
            )));
        }
        if max_consumers > RING_MAX_READERS {
            return Err(ShmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "broadcast ring: at most {RING_MAX_READERS} readers at a time (the stream \
                     lane keeps one demotion word each), {max_consumers} asked"
                ),
            )));
        }
        let (data, data_ro_fd) = ShmRegion::create_anon_ro(bcast_data_size(capacity, slot_size))?;
        unsafe {
            (data.as_ptr() as *mut u64).write_unaligned(BCAST_MAGIC);
            (data.as_ptr().add(8) as *mut u32).write_unaligned(capacity);
            (data.as_ptr().add(12) as *mut u32).write_unaligned(slot_size);
            // tail and pubseq are zero from ftruncate.
        }
        let (s_capacity, s_slot_size) = (STREAM_SLOTS, STREAM_SLOT_SIZE);
        let (stream, stream_ro_fd) = ShmRegion::create_anon_ro(s_size(s_capacity, s_slot_size))?;
        unsafe {
            (stream.as_ptr() as *mut u64).write_unaligned(stream_lane::S_MAGIC);
            (stream.as_ptr().add(8) as *mut u32).write_unaligned(s_capacity);
            (stream.as_ptr().add(12) as *mut u32).write_unaligned(s_slot_size);
            // The tail, `waiting`, `closed`, `attaches` and `demoted` are zero from ftruncate.
        }
        Ok(Self {
            data,
            data_ro_fd,
            capacity,
            slot_size,
            max_consumers,
            stream,
            stream_ro_fd,
            s_capacity,
            s_slot_size,
            wake: new_eventfd()?,
            room: new_eventfd()?,
            room_rx: RoomRx::new(),
            timing,
            state: Mutex::new(Wstate {
                consumers: Vec::new(),
                notified_upto: 0,
                history: PenaltyHistory::default(),
                safe_until: 0,
            }),
            stream_turn: tokio::sync::Mutex::new(()),
            wake_writes: AtomicU64::new(0),
            demoted_total: AtomicU64::new(0),
            stream_frames: AtomicU64::new(0),
            room_spurious: AtomicU64::new(0),
            relay_reserved: std::sync::atomic::AtomicBool::new(false),
            relay_slots: AtomicU64::new(0),
            dgram_looks: AtomicU64::new(0),
            dgram_spurious: AtomicU64::new(0),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Wstate> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn tail(&self) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.data.as_ptr().add(BCAST_OFF_TAIL) as *mut u64) }
    }

    fn pubseq(&self) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.data.as_ptr().add(BCAST_OFF_PUBSEQ) as *mut u64) }
    }

    /// Allocate an audience reader's place: [`register_consumer_as`](Self::register_consumer_as)
    /// with the audience role and no process known.
    pub fn register_consumer(&self) -> Result<RingFds, ShmError> {
        self.register_consumer_as(RingRole::Audience, None)
    }

    /// Allocate a reader's place: a registry page of its own, a liveness pipe and the lowest free
    /// index, the ring's wake and room eventfds, and both lanes' regions. Returns the descriptors
    /// to hand it ([`RingFds`]). `pid` is the reader's process (`SO_PEERCRED` of its attach), the
    /// key its penalties are kept by.
    ///
    /// A place is free again once its reader has left (the pipe it held has no reader), so a ring
    /// serves any number of readers over its life, up to `max_consumers` at once. When all places
    /// are held by live readers the error is [`ShmError::Refused`], which says so and what to do.
    ///
    /// The reader starts at the frame each lane has published **now**: one published after this
    /// call is its, whenever it builds its end, and the stream lane is held for it from now.
    pub fn register_consumer_as(
        &self,
        role: RingRole,
        pid: Option<i32>,
    ) -> Result<RingFds, ShmError> {
        let mut st = self.state();
        st.consumers.retain(|c| !pipe_reader_gone(&c.pipe));
        if role != RingRole::Relay
            && self.relay_reserved.load(Ordering::Relaxed)
            && st.consumers.len() + 1 >= self.max_consumers as usize
            && st.consumers.iter().all(|c| c.role != RingRole::Relay)
        {
            return Err(ShmError::Refused(format!(
                "ring has no free reader slots: {} of its {} places are held by live readers and \
                 the last is kept for the relay forwarder; retry when a reader has left",
                st.consumers.len(),
                self.max_consumers
            )));
        }
        if role == RingRole::Relay && st.consumers.iter().any(|c| c.role == RingRole::Relay) {
            return Err(ShmError::Refused(RELAY_SLOT_TAKEN.to_owned()));
        }
        let Some(idx) = (0..self.max_consumers).find(|i| st.consumers.iter().all(|c| c.idx != *i))
        else {
            return Err(ShmError::Refused(format!(
                "ring has no free reader slots: all {} are held by live readers (a slot frees \
                 when its reader leaves); ask the owner to restart it with room for more, or \
                 retry when a reader has left",
                self.max_consumers
            )));
        };
        let (pipe_r, pipe_w) = liveness_pair()?;
        let (page, reg_fd) = ShmRegion::create_anon(BCAST_ENTRY_SIZE)?;
        let s_start = self.s_tail().load(Ordering::Relaxed);
        unsafe {
            (page.as_ptr() as *mut u64).write_unaligned(BCAST_MAGIC);
            (page.as_ptr().add(8) as *mut u32).write_unaligned(self.max_consumers);
            (page.as_ptr().add(12) as *mut u32).write_unaligned(idx);
            (page.as_ptr().add(BCAST_HDR_D_START) as *mut u64)
                .write_unaligned(self.tail().load(Ordering::Relaxed));
            (page.as_ptr().add(BCAST_HDR_S_START) as *mut u64).write_unaligned(s_start);
            // The cursor starts where the reader starts: the writer is held for it from now.
            AtomicU64::from_ptr(
                page.as_ptr()
                    .add(BCAST_REG_HEADER + stream_lane::BCAST_OFF_CURSOR)
                    as *mut u64,
            )
            .store(s_start, Ordering::Relaxed);
            // parked, parked_at and hold are zero from ftruncate.
        }
        // Keep only a read-only view: what the writer reads of the reader's page, it
        // cannot write; the writable mapping above ends here.
        let entry = ShmRegion::from_fd_ro(reg_fd.as_raw_fd(), BCAST_ENTRY_SIZE)?;
        drop(page);
        let data = self.data_ro_fd.try_clone().map_err(ShmError::Io)?;
        let stream = self.stream_ro_fd.try_clone().map_err(ShmError::Io)?;
        let wake = self.wake.try_clone().map_err(ShmError::Io)?;
        let room = self.room.try_clone().map_err(ShmError::Io)?;
        self.s_demoted(idx).store(0, Ordering::Release);
        match role {
            // The S header counts audience readers: a sender's welcome gate watches for a new one
            // (§4.3), and the forwarder's attach is not a receiver.
            RingRole::Audience => {
                self.s_attaches().fetch_add(1, Ordering::AcqRel);
            }
            RingRole::Relay => {
                self.relay_slots.fetch_add(1, Ordering::AcqRel);
            }
            RingRole::Witness => {}
        }
        st.safe_until = 0;
        st.consumers.push(Consumer {
            idx,
            role,
            pid,
            entry,
            pipe: pipe_w,
            last_cursor: s_start,
            blocked: Duration::ZERO,
            last_seen: None,
            blocking: false,
            demoted: None,
        });
        Ok(RingFds {
            data,
            stream,
            reg: reg_fd,
            pipe: pipe_r,
            wake,
            room,
            idx,
            role,
        })
    }

    /// Keep one place for the relay slot's forwarder: audience readers fill all but one.
    pub fn reserve_relay_slot(&self) {
        self.relay_reserved.store(true, Ordering::Relaxed);
    }

    /// File descriptors this writer holds now: the two sealed lane regions it hands out, the wake and
    /// room eventfds, the room waiter's clone once a wait has made it, and the writer's end of each
    /// reader's liveness link (one per reader in place). The regions it maps hold none.
    pub fn fds_held(&self) -> usize {
        4 + usize::from(self.room_rx.get().is_some()) + self.consumer_count()
    }

    /// Readers in place now (a reader that has left is not counted).
    pub fn consumer_count(&self) -> usize {
        let mut st = self.state();
        st.consumers.retain(|c| !pipe_reader_gone(&c.pipe));
        st.consumers.len()
    }

    /// Total frames published (the absolute tail).
    pub fn published(&self) -> u64 {
        self.tail().load(Ordering::Acquire)
    }

    /// `write(2)` calls the writer made to wake readers: at most one per wave of parkings.
    pub fn wakes(&self) -> u64 {
        self.wake_writes.load(Ordering::Relaxed)
    }

    /// Readers that have set their parked word now.
    pub fn parked_readers(&self) -> usize {
        self.state()
            .consumers
            .iter()
            .filter(|c| c.parked().load(Ordering::SeqCst) != 0)
            .count()
    }

    /// Fill slot `t` with `len` octets (`fill` writes them), marking it mid-write first so a
    /// reader copying its old frame rejects the copy, and publishing its sequence last. The tail
    /// is the caller's to store.
    fn write_slot(&self, t: u64, len: usize, fill: impl FnOnce(&mut [u8])) {
        let slot = unsafe {
            self.data.as_ptr().add(
                BCAST_DATA_HEADER
                    + (t % self.capacity as u64) as usize * bcast_slot_stride(self.slot_size),
            )
        };
        let seq = unsafe { AtomicU64::from_ptr(slot as *mut u64) };
        // Standard seqlock: the marker is stored, then a release fence keeps the payload stores
        // from being observed before it (a release store alone orders what came before it, not what
        // follows), then the payload, then the sequence with release.
        seq.store(BCAST_WRITING, Ordering::Relaxed);
        fence(Ordering::Release);
        unsafe {
            (slot.add(8) as *mut u32).write_unaligned(len as u32);
            fill(std::slice::from_raw_parts_mut(
                slot.add(BCAST_SLOT_HDR),
                len,
            ));
        }
        seq.store(t, Ordering::Release);
    }

    /// Count a publish: the ring-wide counter readers park against.
    fn bump_pubseq(&self) {
        let p = self.pubseq().load(Ordering::Relaxed).wrapping_add(1);
        self.pubseq().store(p, Ordering::Release);
    }

    /// Announce what has been published to the readers that need it: **one** `write(2)` to the
    /// ring's eventfd if any reader parked at or after the last frame announced, none otherwise.
    /// The fence orders the tail and counter stores before the scan of `parked`, as the reader's
    /// own store-then-look orders its `parked` before its look at the tail: one of the two always
    /// sees the other.
    fn announce(&self, st: &mut Wstate) {
        fence(Ordering::SeqCst);
        let needed = st
            .consumers
            .iter()
            .any(|c| c.parked().load(Ordering::SeqCst) != 0 && c.parked_at() >= st.notified_upto);
        if !needed {
            return;
        }
        st.notified_upto = self.pubseq().load(Ordering::Relaxed);
        let one = 1u64.to_ne_bytes();
        // An eventfd write at the counter's ceiling fails with EAGAIN and makes **no edge**, which an
        // edge-triggered waiter needs (a reader that drained the counter and wrote `u64::MAX - 1`
        // would blind every parked reader for ever). So `EAGAIN` is "no edge was made": drain the
        // counter (readers never read it; the writer may) and write again. A reader that fills it
        // again between the drain and the write costs one more round; after a few the readers'
        // bounded park ([`PARK_BACKSTOP`]) is what wakes them.
        for _ in 0..4 {
            let n = unsafe { libc::write(self.wake.as_raw_fd(), one.as_ptr().cast(), 8) };
            if n >= 0 {
                break;
            }
            match std::io::Error::last_os_error().kind() {
                std::io::ErrorKind::Interrupted => {}
                std::io::ErrorKind::WouldBlock => {
                    let mut counter = [0u8; 8];
                    unsafe { libc::read(self.wake.as_raw_fd(), counter.as_mut_ptr().cast(), 8) };
                }
                _ => break,
            }
        }
        self.wake_writes.fetch_add(1, Ordering::Relaxed);
    }

    fn commit(&self, len: usize, fill: impl FnOnce(&mut [u8]), announce: bool) {
        let mut st = self.state();
        let t = self.tail().load(Ordering::Relaxed);
        self.write_slot(t, len, fill);
        self.tail().store(t.wrapping_add(1), Ordering::Release);
        self.bump_pubseq();
        if announce {
            self.announce(&mut st);
        }
    }

    /// Publish one frame in place (zero-copy on the *write* side): `fill` MUST write all `len`
    /// octets into the slot (what it leaves unwritten is the previous lap's frame, which a reader
    /// that joined since must not see). Returns `false` (frame dropped) if `len` exceeds the
    /// slot size. Never blocks on consumers — a lagging reader is lapped, not waited on.
    pub fn publish_with(&self, len: usize, fill: impl FnOnce(&mut [u8])) -> bool {
        if len > self.slot_size as usize {
            return false;
        }
        self.commit(len, fill, true);
        true
    }

    /// Publish one frame (copying `data` into the slot).
    pub fn publish(&self, data: &[u8]) -> bool {
        self.publish_with(data.len(), |slot| slot.copy_from_slice(data))
    }

    /// Publish one frame **without announcing it**: the combining writer's pass publishes its
    /// frames this way and calls [`notify`](Self::notify) once at the end. A caller that forgets
    /// loses nothing: the next ordinary publish, or [`notify`](Self::notify), announces everything
    /// published before it.
    pub fn publish_deferred(&self, data: &[u8]) -> bool {
        if data.len() > self.slot_size as usize {
            return false;
        }
        self.commit(data.len(), |slot| slot.copy_from_slice(data), false);
        true
    }

    /// Announce every frame published so far to the readers that need it: one `write(2)` at most.
    pub fn notify(&self) {
        let mut st = self.state();
        self.announce(&mut st);
    }

    /// Publish a batch: frames in order, in runs of at most 128 slots (half a lane of 256, so a run
    /// never laps itself), the tail stored **once** per run, after its last slot, and one announce
    /// per run. A reader sees a run whole or not at all. A frame longer than the slot is skipped.
    /// Returns the frames published.
    pub fn publish_batch<F: AsRef<[u8]>>(&self, frames: &[F]) -> usize {
        let run = BATCH_SLOTS.min((self.capacity / 2).max(1) as usize);
        let mut published = 0;
        let mut st = self.state();
        for chunk in frames.chunks(run) {
            let t0 = self.tail().load(Ordering::Relaxed);
            let mut t = t0;
            for f in chunk {
                let f = f.as_ref();
                if f.len() > self.slot_size as usize {
                    continue;
                }
                self.write_slot(t, f.len(), |slot| slot.copy_from_slice(f));
                t = t.wrapping_add(1);
            }
            if t != t0 {
                self.tail().store(t, Ordering::Release);
                self.bump_pubseq();
                self.announce(&mut st);
                published += t.wrapping_sub(t0) as usize;
            }
        }
        published
    }
}

/// What a reader is handed: the descriptors of its end of a ring, its index and its role.
#[derive(Debug)]
pub struct RingFds {
    /// The sealed datagram lane's region, to map read-only.
    pub data: OwnedFd,
    /// The sealed stream lane's region, to map read-only.
    pub stream: OwnedFd,
    /// The reader's own registry page, to map read-write.
    pub reg: OwnedFd,
    /// The read end of the liveness pipe: it reads end-of-file when the writer is gone.
    pub pipe: OwnedFd,
    /// The ring's wake eventfd: it is waited on and never read.
    pub wake: OwnedFd,
    /// The ring's room eventfd: the reader writes it when it advances past the frame the writer waits
    /// for. It is written and never read.
    pub room: OwnedFd,
    /// The reader's registry index.
    pub idx: u32,
    /// What the reader is in its ring.
    pub role: RingRole,
}

/// What one look at the lane found.
pub(super) enum Look<T> {
    Ready(T),
    Empty,
    /// The next slot is mid-write, and has stayed so for more looks than a live writer takes.
    Stuck,
}

/// Outcome of a single non-blocking peek at the broadcast ring.
enum BcastPeek {
    Got(Vec<u8>),
    Empty,
    Retry, // slot was being written / overwritten — re-read tail and try again
}

/// The guard of a wait on an edge-triggered eventfd that a reader of the ring can also write
/// (§3.3): how many empty wakes it has had in a row, and whether it has tripped and polls.
#[derive(Default)]
struct WakeGuard {
    empties: u32,
    window: Option<Instant>,
    poll_until: Option<Instant>,
}

impl WakeGuard {
    /// Whether the guard has tripped and the wait polls now.
    fn polling(&mut self, now: Instant) -> bool {
        match self.poll_until {
            Some(until) if now < until => true,
            Some(_) => {
                self.poll_until = None;
                false
            }
            None => false,
        }
    }

    /// A wake found nothing: trip the guard after [`SPURIOUS_WAKES`] in a row inside
    /// [`SPURIOUS_WINDOW`].
    fn note_empty(&mut self, now: Instant) {
        if self
            .window
            .is_none_or(|w| now.duration_since(w) > SPURIOUS_WINDOW)
        {
            self.window = Some(now);
            self.empties = 0;
        }
        self.empties += 1;
        if self.empties >= SPURIOUS_WAKES {
            self.empties = 0;
            self.window = None;
            self.poll_until = Some(now + POLL_FOR);
        }
    }

    /// A wake found what it waited for.
    fn note_ready(&mut self) {
        self.empties = 0;
        self.window = None;
    }
}

/// The reader's spin before it parks on the eventfd, and the rule that sizes it (SHAPES-RING §3.7,
/// §13 item 6, the owner's decision "adaptive").
///
/// A reader that parks costs the writer one `write(2)` per wave of parkings and itself the 8–9 µs
/// of the kernel's wake; a reader that spins catches a frame in under a microsecond but burns a
/// core. So it spins long only while traffic says frames are close together, and backs off to a
/// short spin when they stop. The rule, with its constants:
///
/// * **What it measures.** `w`, how long the reader's last wait lasted: from the first empty look
///   of a [`recv`](BroadcastReader::recv) to the frame in hand (one clock read at each end, never
///   on a recv whose first look finds a frame, so back-to-back traffic pays nothing).
/// * **Warm** (`w` ≤ [`SPIN_WARM`], 100 µs: frames at least 10,000 a second): the next wait spins
///   for [`SPIN_FACTOR`] × `w` (4 ×), at least the floor of [`SPIN_ITERS`] (64) looks, at most 400 µs.
///   A frame that comes at the pace of the last one is caught in the spin and the reader never
///   parks; one that is late by up to three times still is.
/// * **Cold** (`w` > 100 µs, or no wait yet): the next wait spins the floor, 64 looks, and parks.
///   One long wait cools the reader at once, so a reader that traffic has left costs at most one
///   spin of 400 µs after the last frame, then nothing; one short wait warms it again at once.
///
/// [`BroadcastReader::set_spin`] replaces the rule with a fixed count of looks (the bench's table).
struct SpinRule {
    /// [`ADAPTIVE`], or the looks of a fixed spin.
    fixed: AtomicU32,
    /// The last wait's length in nanoseconds, [`COLD`] before any.
    waited_ns: AtomicU64,
}

const ADAPTIVE: u32 = u32::MAX;
const COLD: u64 = u64::MAX;
/// A wait this short or shorter warms the spin.
const SPIN_WARM: Duration = Duration::from_micros(100);
/// How many times the last wait's length the next wait may spin.
const SPIN_FACTOR: u64 = 4;
/// The spin reads the clock once in this many looks.
const SPIN_CLOCK_EVERY: u32 = 8;

impl SpinRule {
    fn new() -> Self {
        Self {
            fixed: AtomicU32::new(ADAPTIVE),
            waited_ns: AtomicU64::new(COLD),
        }
    }

    fn fix(&self, looks: u32) {
        self.fixed.store(looks.min(ADAPTIVE - 1), Ordering::Relaxed);
    }

    fn adapt(&self) {
        self.fixed.store(ADAPTIVE, Ordering::Relaxed);
    }

    /// A wake found nothing: the next wait is not warm until a frame says so.
    fn cool(&self) {
        self.waited_ns.store(COLD, Ordering::Relaxed);
    }

    /// The spin the next wait may make beyond the floor, in nanoseconds.
    fn budget_ns(&self) -> u64 {
        if self.fixed.load(Ordering::Relaxed) != ADAPTIVE {
            return 0;
        }
        match self.waited_ns.load(Ordering::Relaxed) {
            w if w <= SPIN_WARM.as_nanos() as u64 => w * SPIN_FACTOR,
            _ => 0,
        }
    }

    /// Record how long the wait that began at `began` (monotonic ns) lasted, now it has a frame.
    /// A wait with no empty look (`None`) found its frame at once and says nothing.
    fn note_wait(&self, began: Option<u64>) {
        if let Some(b) = began {
            self.waited_ns
                .store(mono_ns().saturating_sub(b), Ordering::Relaxed);
        }
    }

    /// Spin: look again and again until `look` finds something or the spin is spent. The floor is
    /// [`SPIN_ITERS`] looks (or the fixed count); an adaptive spin then goes on to its time
    /// budget, reading the clock once in [`SPIN_CLOCK_EVERY`] looks. Returns what the last look
    /// found (`Empty` when the spin ran out).
    fn run<T>(&self, look: &mut impl FnMut() -> Look<T>) -> Look<T> {
        let fixed = self.fixed.load(Ordering::Relaxed);
        let (floor, budget) = if fixed == ADAPTIVE {
            (SPIN_ITERS, self.budget_ns())
        } else {
            (fixed, 0)
        };
        for _ in 0..floor {
            std::hint::spin_loop();
            let found = look();
            if !matches!(found, Look::Empty) {
                return found;
            }
        }
        if budget == 0 {
            return Look::Empty;
        }
        let until = mono_ns().saturating_add(budget);
        loop {
            for _ in 0..SPIN_CLOCK_EVERY {
                std::hint::spin_loop();
                let found = look();
                if !matches!(found, Look::Empty) {
                    return found;
                }
            }
            if mono_ns() >= until {
                return Look::Empty;
            }
        }
    }
}

/// Consumer end of a broadcast ring: maps the data region **read-only** (cannot
/// forge), its own registry page **read-write** (writes only its own parked words),
/// owns the liveness pipe's read end (EOF = producer gone) and the ring's wake eventfd, and tracks
/// its own absolute cursor. Starts at the frame the writer had published when it registered
/// (new frames only). Lossy: if the producer laps the cursor, frames are counted in
/// [`dropped`](Self::dropped) and the cursor jumps to the oldest still-available frame.
pub struct BroadcastReader {
    data: ShmRegion, // read-only mapping
    reg: ShmRegion,  // read-write mapping
    capacity: u32,
    slot_size: u32,
    idx: u32,
    role: RingRole,
    next: AtomicU64,    // reader-local absolute cursor (next seq wanted)
    dropped: AtomicU64, // frames lost to lapping
    /// The stream lane's region, read-only.
    stream: ShmRegion,
    s_capacity: u32,
    s_slot_size: u32,
    s_next: AtomicU64,   // stream frames consumed: the cursor the writer reads
    s_missed: AtomicU64, // stream frames lost to the writer lapping this reader
    gaps: AtomicU64,
    /// The room eventfd, written when the cursor moves while the writer waits for this reader.
    room_tx: OwnedFd,
    room_writes: AtomicU64,
    wake_rx: tokio::io::unix::AsyncFd<OwnedFd>,
    pipe_rx: tokio::io::unix::AsyncFd<OwnedFd>,
    guard: Mutex<WakeGuard>,
    /// Tasks waiting on the ring now (a forwarder reads each lane in a task of its own): the
    /// parked word is set while there is one.
    waiters: Mutex<u32>,
    spurious_wakes: AtomicU64,
    timer_looks: AtomicU64,
    stuck_slots: AtomicU64,
    in_stuck: AtomicBool,
    /// The spin rule ([`SpinRule`]): adaptive by default.
    spin: SpinRule,
    /// Times a wait parked on the eventfd (a spin that did not find the frame).
    parks: AtomicU64,
}

/// The word a reader sets while it is parked, cleared when the last task that waited has stopped,
/// wherever it stops: a `recv` that is dropped (a relay with no sink) must not leave the writer
/// waking it for ever.
struct Parked<'a>(&'a BroadcastReader);

impl<'a> Parked<'a> {
    /// Say the reader is about to wait, having seen the ring's publish counter at its present
    /// value: the writer writes the eventfd if it publishes anything after this. A second task that
    /// waits while the first does raises `parked_at` to what it has seen: the writer then announces
    /// the next frame, once, for every task that waits (one eventfd wakes them all).
    fn arm(r: &'a BroadcastReader) -> Self {
        r.parks.fetch_add(1, Ordering::Relaxed);
        {
            let mut waiters = r.waiters.lock().unwrap_or_else(|e| e.into_inner());
            r.parked_at()
                .store(r.pubseq().load(Ordering::Acquire), Ordering::Relaxed);
            r.parked().store(1, Ordering::SeqCst);
            *waiters += 1;
        }
        // The stores above and the look that follows are ordered against the writer's tail store
        // and scan: a frame the writer published and did not see this reader parked for is seen
        // by the look.
        fence(Ordering::SeqCst);
        Parked(r)
    }
}

impl Drop for Parked<'_> {
    fn drop(&mut self) {
        let mut waiters = self.0.waiters.lock().unwrap_or_else(|e| e.into_inner());
        *waiters -= 1;
        if *waiters == 0 {
            self.0.parked().store(0, Ordering::Relaxed);
        }
    }
}

/// Read the geometry (`capacity`, `slot_size`) a ring's writer put in the header of a region it
/// handed over, which is read-only to this process: the header is `magic u64 | capacity u32 | slot_size u32`.
fn read_geometry(fd: &OwnedFd, magic: u64, header: usize) -> Result<(u32, u32), ShmError> {
    fstat_at_least(fd.as_raw_fd(), header)?;
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            header,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        );
        if p == libc::MAP_FAILED {
            return Err(ShmError::Io(std::io::Error::last_os_error()));
        }
        let base = p as *const u8;
        let got = (base as *const u64).read_unaligned();
        let cap = (base.add(8) as *const u32).read_unaligned();
        let slen = (base.add(12) as *const u32).read_unaligned();
        libc::munmap(p, header);
        if got != magic {
            return Err(ShmError::InvalidMagic);
        }
        Ok((cap, slen))
    }
}

impl BroadcastReader {
    /// Build a reader from the descriptors the producer handed
    /// ([`BroadcastWriter::register_consumer`] / [`connect_broadcast_handoff`]): `data` sealed
    /// against writes, `reg` the reader's own registry page (read-write), `pipe` the liveness pipe's
    /// read end, `wake` the ring's eventfd. A region the producer has not sealed against resizing
    /// (and the data region against writing) is refused with the reason, on Linux.
    /// Geometry is read from the (producer-written, read-only) data header and
    /// **bounded** so a bogus size can never drive an over-map. Must run within a
    /// Tokio runtime (for the wake `AsyncFd`s).
    pub fn from_fds(fds: RingFds) -> Result<Self, ShmError> {
        let RingFds {
            data: data_fd,
            stream: stream_fd,
            reg: reg_fd,
            pipe,
            wake,
            room,
            idx,
            role,
        } = fds;
        // What a peer hands over must be unshrinkable under our mappings, and the lanes' regions
        // unwritable by anyone, before they are mapped or read.
        check_peer_seals(data_fd.as_raw_fd(), false)?;
        check_peer_seals(stream_fd.as_raw_fd(), false)?;
        check_peer_seals(reg_fd.as_raw_fd(), true)?;
        let (capacity, slot_size) = read_geometry(&data_fd, BCAST_MAGIC, BCAST_DATA_HEADER)?;
        if capacity == 0
            || slot_size == 0
            || capacity > BCAST_MAX_SLOTS
            || slot_size > BCAST_MAX_SLOT
            || bcast_data_size(capacity, slot_size) > BCAST_MAX_MAP
        {
            return Err(ShmError::InvalidMagic);
        }
        let data = ShmRegion::from_fd_sealed(
            data_fd.as_raw_fd(),
            bcast_data_size(capacity, slot_size),
            false,
        )?;
        let (s_capacity, s_slot_size) =
            read_geometry(&stream_fd, stream_lane::S_MAGIC, stream_lane::S_HEADER)?;
        if s_capacity == 0
            || s_slot_size == 0
            || s_capacity > STREAM_MAX_SLOTS
            || s_slot_size > BCAST_MAX_SLOT
            || s_size(s_capacity, s_slot_size) > BCAST_MAX_MAP
        {
            return Err(ShmError::InvalidMagic);
        }
        let stream = ShmRegion::from_fd_sealed(
            stream_fd.as_raw_fd(),
            s_size(s_capacity, s_slot_size),
            false,
        )?;
        // The reader's own page: header (magic, max_consumers, idx, starts) and its one entry. Only
        // this reader holds its fd, so what it finds in the header is what the writer wrote
        // unless this reader itself changed it.
        let reg = ShmRegion::from_fd_sealed(reg_fd.as_raw_fd(), BCAST_ENTRY_SIZE, true)?;
        let (magic, max_consumers, start, s_start) = unsafe {
            (
                (reg.as_ptr() as *const u64).read_unaligned(),
                (reg.as_ptr().add(8) as *const u32).read_unaligned(),
                (reg.as_ptr().add(BCAST_HDR_D_START) as *const u64).read_unaligned(),
                (reg.as_ptr().add(BCAST_HDR_S_START) as *const u64).read_unaligned(),
            )
        };
        if magic != BCAST_MAGIC || idx >= max_consumers || idx >= RING_MAX_READERS {
            return Err(ShmError::InvalidMagic);
        }
        set_nonblock_cloexec(pipe.as_raw_fd())?;
        set_nonblock_cloexec(wake.as_raw_fd())?;
        set_nonblock_cloexec(room.as_raw_fd())?;
        let pipe_rx = tokio::io::unix::AsyncFd::with_interest(pipe, tokio::io::Interest::READABLE)
            .map_err(ShmError::Io)?;
        // Edge-triggered and readable only: the counter is never read, so it is always readable,
        // and each write is a new edge.
        let wake_rx = tokio::io::unix::AsyncFd::with_interest(wake, tokio::io::Interest::READABLE)
            .map_err(ShmError::Io)?;

        // Start where the writer was when it registered this reader — a new subscriber sees new
        // frames, not the buffered backlog (matches Aeron/Spark "join the live stream"), and not
        // a frame published between the registration and now. A start ahead of the tail (the
        // header is this reader's own) is the live tail.
        let tail = unsafe {
            AtomicU64::from_ptr(data.as_ptr().add(BCAST_OFF_TAIL) as *mut u64)
                .load(Ordering::Acquire)
        };
        let s_tail = unsafe {
            AtomicU64::from_ptr(stream.as_ptr().add(stream_lane::S_OFF_TAIL) as *mut u64)
                .load(Ordering::Acquire)
        };
        let s_next = s_start.min(s_tail);
        let reader = Self {
            data,
            reg,
            capacity,
            slot_size,
            idx,
            role,
            next: AtomicU64::new(start.min(tail)),
            dropped: AtomicU64::new(0),
            stream,
            s_capacity,
            s_slot_size,
            s_next: AtomicU64::new(s_next),
            s_missed: AtomicU64::new(0),
            gaps: AtomicU64::new(0),
            room_tx: room,
            room_writes: AtomicU64::new(0),
            wake_rx,
            pipe_rx,
            guard: Mutex::new(WakeGuard::default()),
            waiters: Mutex::new(0),
            spurious_wakes: AtomicU64::new(0),
            timer_looks: AtomicU64::new(0),
            stuck_slots: AtomicU64::new(0),
            in_stuck: AtomicBool::new(false),
            spin: SpinRule::new(),
            parks: AtomicU64::new(0),
        };
        reader.set_cursor(s_next);
        Ok(reader)
    }

    fn tail(&self) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.data.as_ptr().add(BCAST_OFF_TAIL) as *mut u64) }
    }
    fn pubseq(&self) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.data.as_ptr().add(BCAST_OFF_PUBSEQ) as *mut u64) }
    }
    fn parked(&self) -> &AtomicU32 {
        let off = BCAST_REG_HEADER + BCAST_OFF_PARKED;
        unsafe { AtomicU32::from_ptr(self.reg.as_ptr().add(off) as *mut u32) }
    }
    fn parked_at(&self) -> &AtomicU64 {
        let off = BCAST_REG_HEADER + BCAST_OFF_PARKED_AT;
        unsafe { AtomicU64::from_ptr(self.reg.as_ptr().add(off) as *mut u64) }
    }

    /// Frames lost to lapping (producer overwrote them before this reader caught up).
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    /// Frames the writer has published so far (the ring's absolute tail): a reader that
    /// has received `n` of them since it attached, from `published() - n` frames it did
    /// not, knows what it missed.
    pub fn published(&self) -> u64 {
        self.tail().load(Ordering::Acquire)
    }
    /// This reader's registry index.
    pub fn index(&self) -> u32 {
        self.idx
    }
    /// Wakes that found nothing to read (a flood of writes to the eventfd by a reader of the
    /// ring, or a stale edge): the guard of §3.3 counts them.
    pub fn spurious_wakes(&self) -> u64 {
        self.spurious_wakes.load(Ordering::Relaxed)
    }
    /// Looks made on the 1 ms timer instead of on an edge (the guard of §3.3 tripped, or the next
    /// slot is stuck mid-write).
    pub fn timer_looks(&self) -> u64 {
        self.timer_looks.load(Ordering::Relaxed)
    }
    /// Times the next slot was found mid-write for longer than a live writer takes.
    pub fn stuck_slots(&self) -> u64 {
        self.stuck_slots.load(Ordering::Relaxed)
    }

    /// Fix the reader's spin at `looks` looks before it parks, in place of the adaptive rule
    /// ([`SpinRule`]). A reader that spins for as long as frames arrive apart never parks and is
    /// woken in under a microsecond, at a core's cost; one that parks costs the writer a wake per
    /// frame. The bench's `RG_SPIN` sets this to measure the table of SHAPES-RING §3.7.
    pub fn set_spin(&self, looks: u32) {
        self.spin.fix(looks);
    }

    /// Return the reader to the adaptive spin rule ([`SpinRule`]), the default.
    pub fn set_adaptive_spin(&self) {
        self.spin.adapt();
    }

    /// How long the next wait may spin beyond its floor of looks, in nanoseconds: what the rule
    /// has settled on from the last wait (0 when traffic is cold or the spin is fixed).
    pub fn spin_budget_ns(&self) -> u64 {
        self.spin.budget_ns()
    }

    /// Times a wait parked on the ring's eventfd: a spin that ran out before a frame came.
    pub fn parks(&self) -> u64 {
        self.parks.load(Ordering::Relaxed)
    }

    /// Resume at the live tail. A relay with no live sink reads nothing (its `recv` is not
    /// polled, so it is not parked and costs the writer no write); at its first sink it calls this
    /// and the frames it ignored are neither replayed nor counted as lapped.
    pub fn resume_at_live(&self) {
        self.next
            .store(self.tail().load(Ordering::Acquire), Ordering::Relaxed);
    }

    fn peek(&self) -> BcastPeek {
        let t = self.tail().load(Ordering::Acquire);
        let mut next = self.next.load(Ordering::Relaxed);
        if next >= t {
            return BcastPeek::Empty;
        }
        // DropOld: if the cursor is older than the oldest retained frame, jump forward.
        let oldest = t.saturating_sub(self.capacity as u64);
        if next < oldest {
            self.dropped.fetch_add(oldest - next, Ordering::Relaxed);
            next = oldest;
            self.next.store(next, Ordering::Relaxed);
        }
        let slot = unsafe {
            self.data.as_ptr().add(
                BCAST_DATA_HEADER
                    + (next % self.capacity as u64) as usize * bcast_slot_stride(self.slot_size),
            )
        };
        let seq = unsafe { AtomicU64::from_ptr(slot as *mut u64) };
        let s1 = seq.load(Ordering::Acquire);
        if s1 != next {
            // s1 == BCAST_WRITING (mid-write) or s1 > next (already lapped) → retry.
            return BcastPeek::Retry;
        }
        let len = unsafe { (slot.add(8) as *const u32).read_unaligned() as usize }
            .min(self.slot_size as usize);
        // One write of the octets, not a zero-fill and then the copy: the buffer is only exposed
        // after the seqlock check below passes.
        let mut buf = Vec::<u8>::with_capacity(len);
        unsafe {
            std::ptr::copy_nonoverlapping(slot.add(BCAST_SLOT_HDR), buf.as_mut_ptr(), len);
            buf.set_len(len);
        }
        // Seqlock check: reject if the producer overwrote the slot during the copy.
        // The copy is ordered before this re-check by an acquire fence (an acquire load orders what
        // follows it, not the reads before it).
        fence(Ordering::Acquire);
        if seq.load(Ordering::Relaxed) != next {
            return BcastPeek::Retry;
        }
        self.next.store(next + 1, Ordering::Release);
        BcastPeek::Got(buf)
    }

    /// One look at the lane. A slot that stays mid-write for more looks than a live writer takes
    /// (`4 × capacity + 16`: a hot producer lapping the exact slot is bounded too) is
    /// [`Stuck`](Look::Stuck): the lane is treated as empty and polled, never spun on.
    fn look(&self) -> Look<Vec<u8>> {
        let budget = 4 * self.capacity as u64 + 16;
        for _ in 0..budget {
            match self.peek() {
                BcastPeek::Got(b) => return Look::Ready(b),
                BcastPeek::Empty => {
                    self.in_stuck.store(false, Ordering::Relaxed);
                    return Look::Empty;
                }
                BcastPeek::Retry => std::hint::spin_loop(),
            }
        }
        Look::Stuck
    }

    /// Count a stuck slot (once per episode) and warn at most once a minute.
    fn note_stuck(&self) {
        if self.in_stuck.swap(true, Ordering::Relaxed) {
            return;
        }
        self.stuck_slots.fetch_add(1, Ordering::Relaxed);
        static LAST_WARN: AtomicU64 = AtomicU64::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let last = LAST_WARN.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 60 && LAST_WARN.swap(now, Ordering::Relaxed) == last {
            tracing::warn!(
                "broadcast ring: the writer left a slot mid-write and the reader is polling for it \
                 once a millisecond instead of waiting; the ring's owner is stuck or hostile — a \
                 frame behind the slot waits until it finishes the write or the owner is stopped"
            );
        }
    }

    /// Non-blocking receive of the next frame (a copy). `None` if no new frame is
    /// available right now (lapped frames are skipped and counted in `dropped`).
    pub fn try_recv(&self) -> Option<Vec<u8>> {
        match self.look() {
            Look::Ready(b) => Some(b),
            Look::Empty => None,
            Look::Stuck => {
                self.note_stuck();
                None
            }
        }
    }

    /// Whether the guard has tripped and the reader is polling now.
    fn polling(&self) -> bool {
        let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        g.polling(Instant::now())
    }

    /// A wake found nothing: count it, and trip the guard after [`SPURIOUS_WAKES`] in a row
    /// inside [`SPURIOUS_WINDOW`].
    fn note_empty_wake(&self) {
        self.spurious_wakes.fetch_add(1, Ordering::Relaxed);
        let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        g.note_empty(Instant::now());
    }

    fn note_ready(&self) {
        let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        g.note_ready();
    }

    /// Wait one poll interval (the guard has tripped, or a slot is stuck).
    async fn timer_look(&self) {
        self.timer_looks.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(POLL_EVERY).await;
    }

    /// Blocking (async) receive of the next datagram-lane frame: look, spin, park on the ring's
    /// eventfd, look again. `None` when the producer is gone (liveness pipe EOF) and nothing it
    /// published is left — end of stream.
    ///
    /// Cancel-safe: a dropped `recv` leaves the reader not parked.
    pub async fn recv(&self) -> Option<Vec<u8>> {
        self.wait_for(|| self.look()).await
    }

    /// Wait for `look` to find something: look, spin, park on the ring's eventfd, look again. One
    /// wait serves either lane, since the ring has one wake. `None` when the writer is gone and the
    /// last look finds nothing.
    pub(super) async fn wait_for<T>(&self, mut look: impl FnMut() -> Look<T>) -> Option<T> {
        // When this wait began (its first empty look), for the spin rule.
        let mut began: Option<u64> = None;
        loop {
            // Look, then spin.
            let mut found = look();
            if matches!(found, Look::Empty) {
                began.get_or_insert_with(mono_ns);
                if !self.polling() {
                    found = self.spin.run(&mut look);
                }
            }
            match found {
                Look::Ready(b) => {
                    self.note_ready();
                    self.spin.note_wait(began);
                    return Some(b);
                }
                Look::Stuck => {
                    self.note_stuck();
                    self.timer_look().await;
                    continue;
                }
                Look::Empty => {}
            }
            if self.polling() {
                self.timer_look().await;
                continue;
            }
            // Park: say so, look once more, and only then wait for an edge.
            let park = Parked::arm(self);
            match look() {
                Look::Ready(b) => {
                    self.note_ready();
                    self.spin.note_wait(began);
                    return Some(b);
                }
                Look::Stuck => {
                    drop(park);
                    self.note_stuck();
                    self.timer_look().await;
                    continue;
                }
                Look::Empty => {}
            }
            let outcome = tokio::select! {
                biased;
                edge = self.wake_rx.readable() => match edge {
                    // The tick in `clear_ready` closes the window between our last look and this
                    // clear: an edge that came after the guard was made stays set.
                    Ok(mut g) => {
                        g.clear_ready();
                        Woke::Edge
                    }
                    Err(_) => Woke::WriterGone,
                },
                _ = self.pipe_rx.readable() => Woke::WriterGone,
                // A lost edge is latency, never liveness: a reader parks for at most this long.
                _ = tokio::time::sleep(PARK_BACKSTOP) => Woke::Backstop,
            };
            drop(park);
            if matches!(outcome, Woke::WriterGone) {
                // What it published before it went is still in the ring.
                return match look() {
                    Look::Ready(b) => Some(b),
                    _ => None,
                };
            }
            match look() {
                Look::Ready(b) => {
                    self.note_ready();
                    self.spin.note_wait(began);
                    return Some(b);
                }
                Look::Stuck => self.note_stuck(),
                // A wake that finds nothing is not traffic: it cools the spin (a flood of them must
                // not re-arm a long spin each time) and counts toward the guard. The backstop's own
                // look is neither.
                Look::Empty if matches!(outcome, Woke::Edge) => {
                    self.spin.cool();
                    self.note_empty_wake();
                }
                Look::Empty => {}
            }
        }
    }
}

/// First octet of a refusal on the broadcast handoff: where a hand-over's fd message
/// would be, the owner sends `REFUSAL`, one octet of length and that many octets of
/// reason, and closes. A reader that gets no fds reads the reason and returns it.
const REFUSAL: u8 = 0xEE;

/// Descriptors of a broadcast hand-over, in order: the datagram lane's region, the stream
/// lane's region, the registry page, the liveness pipe, the wake eventfd and the room eventfd
/// (the SPSC face's count is `spsc::RING_FDS`, another hand-over).
const BCAST_FDS: usize = 6;

/// What the owner answers a reader's request with, ahead of anything else: go on.
const GO_ON: u8 = 0x01;

/// The user and process on the other end of a connected unix socket (`SO_PEERCRED`: what the
/// kernel recorded when it connected, which the peer cannot choose).
fn peer_cred(fd: std::os::unix::io::RawFd) -> Option<(u32, i32)> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt fills the ucred it is given, of the length it is given.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (r == 0 && len as usize == std::mem::size_of::<libc::ucred>()).then_some((cred.uid, cred.pid))
}

/// Tell a client, best effort, why it is not given the ring.
fn refuse(s: &mut std::os::unix::net::UnixStream, reason: &str) {
    use std::io::Write;
    let bytes = reason.as_bytes();
    let n = bytes.len().min(255);
    let mut msg = Vec::with_capacity(2 + n);
    msg.push(REFUSAL);
    msg.push(n as u8);
    msg.extend_from_slice(&bytes[..n]);
    let _ = s.write_all(&msg);
}

/// Who may attach to a ring beyond holding its secret (SHAPES-RING §5.3 item 5). Every connection
/// is also held to the owner's own user (`SO_PEERCRED`), with no exception: the ring's socket
/// directory is `0700`, so no other user reaches it, and a descriptor that reached another user
/// some other way is refused here.
#[derive(Clone, Default)]
pub struct RingAccess {
    /// The relay capability, [`relay_capability_token`](crate::ring_carrier::relay_capability_token)
    /// of the ring's relay secret: a reader that proves it holds the ring's **relay slot** (the
    /// forwarder that carries the ring to links). `None`: the ring has no relay slot and a request
    /// for it is refused. A capability: it is not shown by `Debug` and is zeroed when this drops.
    pub relay: Option<ShmToken>,
}

impl std::fmt::Debug for RingAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingAccess")
            .field("relay", &self.relay.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Drop for RingAccess {
    fn drop(&mut self) {
        if let Some(token) = &mut self.relay {
            zeroize::Zeroize::zeroize(token);
        }
    }
}

/// Hand-overs one ring runs at once. An authorized peer that holds one of these places and says
/// nothing holds it for [`HANDSHAKE_TIMEOUT`](super::HANDSHAKE_TIMEOUT) at most; one that arrives
/// with all taken is told so and closed.
const HANDOVERS_MAX: usize = 16;

/// How a hand-over ended badly.
enum Handover {
    /// A reader asked for the relay slot and did not prove its secret: counted against its process
    /// like a wrong capability (it holds the audience secret, not the relay's).
    NotRelay(std::io::Error),
    /// The reader proved the capability and then did not ask for a role: counted against its
    /// process like an unfinished handshake (a peer that authenticates and goes silent costs the
    /// owner a place for 5 s, so it is not free).
    Silent(std::io::Error),
    /// Anything else: the client left, the socket failed, the ring had no place, the uid was not
    /// the owner's. The client was told why where it could be.
    Failed(std::io::Error),
}

impl From<std::io::Error> for Handover {
    fn from(e: std::io::Error) -> Self {
        Handover::Failed(e)
    }
}

/// The context the relay proof is bound to: the two processes' pids, each as the kernel tells the
/// end that holds the socket (`SO_PEERCRED` for the other, `getpid` for itself). A process that
/// relays bytes between a forwarder and the ring's owner is a third pid, so the proof that verifies
/// at one end does not at the other.
fn relay_ctx(server_pid: i32, client_pid: i32) -> Vec<u8> {
    let mut ctx = b"ndn-channel\x00relay-proof\x00".to_vec();
    ctx.extend_from_slice(&server_pid.to_le_bytes());
    ctx.extend_from_slice(&client_pid.to_le_bytes());
    ctx
}

/// One authorized connection's hand-over, on a blocking task: read the role the reader asks for,
/// check its user (`SO_PEERCRED`) against the ring's, for the relay slot run a second mutual
/// authentication of the relay secret on fresh nonces, then register the reader and send its
/// descriptors.
fn hand_over(
    s: &mut std::os::unix::net::UnixStream,
    ring: &BroadcastWriter,
    access: &RingAccess,
    owner: u32,
) -> Result<(), Handover> {
    use std::io::{Read, Write};
    // The request is one octet the client sends as soon as it has authenticated; a client that
    // does not is a handshake that failed, after the deadline.
    s.set_read_timeout(Some(super::HANDSHAKE_TIMEOUT))?;
    let mut ask = [0u8; 1];
    s.read_exact(&mut ask).map_err(Handover::Silent)?;
    let Some((uid, pid)) = peer_cred(s.as_raw_fd()) else {
        let reason = "the ring's owner could not read the credentials of the process that \
                      connected (SO_PEERCRED), so it cannot tell whose it is and refuses it; \
                      connect over a unix socket the kernel labels (a local process)";
        refuse(s, reason);
        return Err(Handover::Failed(std::io::Error::other(reason)));
    };
    if uid != owner {
        let reason = format!(
            "ring attach by uid {uid} refused: this ring serves uid {owner} only; run the reader \
             as the same user"
        );
        refuse(s, &reason);
        return Err(Handover::Failed(std::io::Error::other(reason)));
    }
    let Some(role) = RingRole::from_code(ask[0]) else {
        let reason = format!(
            "the reader asked for role {}, which this ring's owner does not know: update the \
             reader",
            ask[0]
        );
        refuse(s, &reason);
        return Err(Handover::Failed(std::io::Error::other(reason)));
    };
    if role == RingRole::Relay {
        let Some(relay) = access.relay.as_ref() else {
            let reason = "this ring has no relay slot: its owner gave it no relay secret; attach \
                          as an audience reader, or ask the owner to offer the ring with one";
            refuse(s, reason);
            return Err(Handover::Failed(std::io::Error::other(reason)));
        };
        s.write_all(&[GO_ON])?;
        let end = std::time::Instant::now() + super::HANDSHAKE_TIMEOUT;
        // SAFETY: getpid has no arguments and cannot fail.
        let ctx = relay_ctx(unsafe { libc::getpid() }, pid);
        let proved = super::auth_server_over_ctx(
            &mut Bounded {
                s: &mut *s,
                end,
                silent: "the client",
            },
            relay,
            &ctx,
        );
        if !matches!(proved, Ok(super::Auth::Proved)) {
            let why = match proved {
                Err(e) => format!("the client did not complete the relay proof ({e})"),
                _ => "the client's relay proof is wrong".to_owned(),
            };
            refuse(
                s,
                "the relay proof failed: this process holds the ring's secret and may attend it as \
                 an audience reader, but it does not hold the relay secret that the forwarder \
                 carrying the ring to links holds",
            );
            return Err(Handover::NotRelay(std::io::Error::other(why)));
        }
    } else {
        s.write_all(&[GO_ON])?;
    }
    // What follows is bounded like the rest of the exchange.
    let _ = s.set_read_timeout(None);
    let _ = s.set_write_timeout(Some(super::HANDSHAKE_TIMEOUT));
    match ring.register_consumer_as(role, Some(pid)) {
        Ok(fds) => {
            send_fds(
                s.as_raw_fd(),
                &[
                    fds.data.as_raw_fd(),
                    fds.stream.as_raw_fd(),
                    fds.reg.as_raw_fd(),
                    fds.pipe.as_raw_fd(),
                    fds.wake.as_raw_fd(),
                    fds.room.as_raw_fd(),
                ],
            )?;
            // The registry index follows the fd message as four bytes, then the role.
            s.write_all(&fds.idx.to_le_bytes())?;
            s.write_all(&[fds.role.code()])?;
            Ok(())
        }
        Err(e) => {
            let reason = match &e {
                ShmError::Refused(why) => why.clone(),
                other => format!("the ring's owner could not set up a reader slot: {other}"),
            };
            refuse(s, &reason);
            Err(Handover::Failed(std::io::Error::other(reason)))
        }
    }
}

/// **Broadcast handoff (producer side):** serve the ring fds to **every** authorized
/// consumer that connects (unlike the 1:1 sealed handoff, this loops). A connection is served
/// when its peer proved the ring's capability, **and** the kernel says (`SO_PEERCRED`) that its
/// user is the ring's owner: a reader of another user is told why and given nothing, whatever it
/// proved. A reader that asks for the relay slot also proves the relay secret
/// ([`RingAccess::relay`]), a second mutual authentication on fresh nonces and bound to the two
/// processes, and at most one live reader holds the slot. Each consumer gets a fresh registry page
/// and liveness socket via [`BroadcastWriter::register_consumer_as`] and the ring's wake and room
/// eventfds; the six fds ride one `SCM_RIGHTS` message and the registry index and role follow as five
/// bytes. Unauthorized connectors are bounded per process ([`UnauthGate`](super::UnauthGate), never a
/// uid as a whole: the uid is the ring's only legitimate population): one process over its bound is
/// refused while the others are still served.
///
/// Each connection's handshake and hand-over run apart from this loop (at most
/// [`HANDOVERS_MAX`] hand-overs at once) and are bounded by
/// [`HANDSHAKE_TIMEOUT`](super::HANDSHAKE_TIMEOUT), so a peer that connects and says nothing, or
/// that authenticates and then says nothing, delays no one but itself. **A failure with one
/// connection never ends the loop**: a reader that leaves after authenticating, a socket that fails
/// mid-hand-over, a ring with no free reader slot (the client is told why, in a refusal it reads) are
/// logged, with what to do, and the next connection is served. Runs until the listener fails or is
/// dropped (spawn it and hold the handle).
pub async fn serve_broadcast_handoff(
    listener: tokio::net::UnixListener,
    token: ShmToken,
    writer: std::sync::Arc<BroadcastWriter>,
    access: RingAccess,
) -> std::io::Result<()> {
    let mut hs = Handoff::for_ring(listener, token, "broadcast handoff");
    // SAFETY: geteuid has no arguments and cannot fail.
    let owner = unsafe { libc::geteuid() };
    if access.relay.is_some() {
        // A ring with a relay slot keeps one place for its forwarder.
        writer.reserve_relay_slot();
    }
    let access = std::sync::Arc::new(access);
    let mut handovers = tokio::task::JoinSet::new();
    loop {
        let done = tokio::select! {
            authorized = hs.next_authorized() => {
                let mut s = authorized?;
                if handovers.len() >= HANDOVERS_MAX {
                    refuse(
                        &mut s,
                        "the ring's owner is serving as many readers as it takes at once: try again \
                         in a moment",
                    );
                    continue;
                }
                let (ring, rules) = (
                    std::sync::Arc::clone(&writer),
                    std::sync::Arc::clone(&access),
                );
                handovers.spawn_blocking(move || {
                    let who = peer_cred(s.as_raw_fd());
                    (hand_over(&mut s, &ring, &rules, owner), who)
                });
                continue;
            }
            Some(done) = handovers.join_next(), if !handovers.is_empty() => done,
        };
        let counted = |gate: &mut super::UnauthGate, who: Option<(u32, i32)>| {
            super::note_unauthorized(
                gate,
                who.map_or(super::Peer::Unidentified, |(uid, pid)| {
                    super::Peer::Process {
                        uid,
                        pid: Some(pid),
                    }
                }),
                "broadcast handoff",
            );
        };
        match done {
            Ok((Ok(()), _)) => {}
            Ok((Err(Handover::Failed(e)), _)) => {
                hs.handover_failed("could not hand the ring to an authorized reader", &e);
            }
            Ok((Err(Handover::NotRelay(e)), who)) => {
                counted(&mut hs.gate, who);
                hs.handover_failed("a reader asked for the relay slot and did not prove it", &e);
            }
            Ok((Err(Handover::Silent(e)), who)) => {
                counted(&mut hs.gate, who);
                hs.handover_failed("a reader authenticated and then did not ask for a role", &e);
            }
            Err(e) => hs.handover_failed("the hand-over task failed", &e),
        }
    }
}

/// **Broadcast handoff (consumer side):** connect, mutually authenticate, say which role it
/// attends as, and receive the ring's fds ([`RingFds`]) and this consumer's registry index and
/// role. With `relay` (the ring's relay capability) it asks for the relay slot and proves the relay
/// secret in a second mutual authentication: an owner that cannot prove it too is refused. Blocking
/// — call via `spawn_blocking`, then build the reader in async context. The whole exchange is bounded
/// by [`HANDSHAKE_TIMEOUT`](super::HANDSHAKE_TIMEOUT): an owner that does not answer is a `TimedOut`
/// error that says so, and an owner with no place for this reader is [`ShmError::Refused`] with its
/// reason.
pub fn connect_broadcast_handoff(
    path: &std::path::Path,
    token: &ShmToken,
    relay: Option<&ShmToken>,
) -> Result<RingFds, ShmError> {
    connect_broadcast_handoff_as(path, token, relay, false)
}

/// [`connect_broadcast_handoff`], asking for the [`RingRole::Witness`] role when `witness` is set
/// (an audience reader that the writer does not count as an attach). `witness` and `relay` are
/// not asked together: the relay role is asked when `relay` is given.
pub fn connect_broadcast_handoff_as(
    path: &std::path::Path,
    token: &ShmToken,
    relay: Option<&ShmToken>,
    witness: bool,
) -> Result<RingFds, ShmError> {
    use std::io::{Read, Write};
    let (mut s, end) = client_session(path, token, "broadcast handoff")?;
    let asked = if relay.is_some() {
        RingRole::Relay
    } else if witness {
        RingRole::Witness
    } else {
        RingRole::Audience
    };
    {
        let mut b = Bounded {
            s: &mut s,
            end,
            silent: "the ring's owner",
        };
        b.write_all(&[asked.code()]).map_err(ShmError::Io)?;
        let mut status = [0u8; 1];
        b.read_exact(&mut status).map_err(ShmError::Io)?;
        if status[0] == REFUSAL {
            return Err(ShmError::Refused(read_refusal(&mut b)?));
        }
        if status[0] != GO_ON {
            return Err(ShmError::Io(std::io::Error::other(format!(
                "broadcast handoff: the ring's owner answered {:#04x} to the request: update this \
                 process or the ring's owner",
                status[0]
            ))));
        }
        if let Some(relay) = relay {
            // SAFETY: getpid has no arguments and cannot fail.
            let ctx = match peer_cred(b.s.as_raw_fd()) {
                Some((_, server_pid)) => relay_ctx(server_pid, unsafe { libc::getpid() }),
                None => {
                    return Err(ShmError::Refused(
                        "could not read the credentials of the ring's owner (SO_PEERCRED), so the \
                         relay proof cannot be bound to it: attach from a process on the same host"
                            .to_owned(),
                    ));
                }
            };
            let proved = super::auth_client_over_ctx(&mut b, relay, &ctx).map_err(ShmError::Io)?;
            if !proved {
                return Err(ShmError::Refused(
                    "the ring's owner could not prove the ring's relay secret, or this process \
                     holds another: the relay slot is the forwarder's, given the relay secret the \
                     ring was offered with; use the secret the channel's owner gave this \
                     forwarder"
                        .to_owned(),
                ));
            }
        }
    }
    let fds = recv_fds_by(&mut s, end, BCAST_FDS)?;
    let mut b = Bounded {
        s: &mut s,
        end,
        silent: "the ring's owner",
    };
    if fds.is_empty() {
        return Err(ShmError::Refused(read_refusal(&mut b)?));
    }
    if fds.len() != BCAST_FDS {
        return Err(ShmError::Io(std::io::Error::other(format!(
            "broadcast handoff: expected {BCAST_FDS} ring fds, got {}",
            fds.len()
        ))));
    }
    let mut idx_buf = [0u8; 5];
    b.read_exact(&mut idx_buf).map_err(ShmError::Io)?;
    let role = RingRole::from_code(idx_buf[4]).ok_or_else(|| {
        ShmError::Io(std::io::Error::other(format!(
            "broadcast handoff: the ring's owner named a role {} this reader does not know: \
             update this process",
            idx_buf[4]
        )))
    })?;
    if role != asked {
        return Err(ShmError::Io(std::io::Error::other(format!(
            "broadcast handoff: the ring's owner handed over the {role:?} role to a reader that \
             asked for {asked:?}: refusing a place the owner did not mean for it"
        ))));
    }
    let mut it = fds.into_iter();
    let data = it.next().unwrap();
    let stream = it.next().unwrap();
    let reg = it.next().unwrap();
    let pipe = it.next().unwrap();
    let wake = it.next().unwrap();
    let room = it.next().unwrap();
    Ok(RingFds {
        data,
        stream,
        reg,
        pipe,
        wake,
        room,
        idx: u32::from_le_bytes(idx_buf[..4].try_into().unwrap()),
        role,
    })
}

/// A refusal's text, after its marker octet: its length, then the reason.
fn read_refusal(b: &mut Bounded<'_>) -> Result<String, ShmError> {
    use std::io::Read;
    let mut len = [0u8; 1];
    b.read_exact(&mut len).map_err(ShmError::Io)?;
    let mut why = vec![0u8; len[0] as usize];
    b.read_exact(&mut why).map_err(ShmError::Io)?;
    Ok(String::from_utf8_lossy(&why).into_owned())
}

/// The wake tests: a child module of this one, they reach the ring's private words.
#[cfg(test)]
#[path = "ring_wake_tests.rs"]
mod wake_tests;

/// The stream lane's tests: a child module of this one.
#[cfg(test)]
#[path = "ring_lane_tests.rs"]
mod lane_tests;

/// The access tests: who may attach and as what. A child module of this one.
#[cfg(test)]
#[path = "ring_access_tests.rs"]
mod access_tests;

/// The relay slot's page words, tested: a child module of this one (it reaches the registry page).
#[cfg(test)]
#[path = "relay_words_tests.rs"]
mod relay_words_tests;
