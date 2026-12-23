//! The ring carrier: a one-writer, many-reader broadcast ring as a [`Transport`], for channel
//! frames between processes of one host (docs/specs/channel.md, the carrier a face must provide).
//! Linux only: the ring's wake is an eventfd that no reader ever reads (SHAPES-RING §3.1), and its
//! seals are memfd seals (`channel.md` §13.12 item 19a).
//!
//! A [`RingFace`] is one end of a [`BroadcastWriter`]/[`BroadcastReader`] ring
//! ([`spsc`](crate::spsc)): the sender's process **offers** the ring ([`RingFace::offer`]) and a
//! receiver's process **attaches** to it ([`RingFace::attach`]); the host adds each face to its
//! forwarder, whose side table routes the frames (the writer is a sink, a reader a route's source).
//!
//! * **The writer is send-only; its datagram lane never waits.** [`send_side`](Transport::send_side)
//!   and [`forward_side`](Transport::forward_side) publish a datagram-class frame into the ring's
//!   datagram lane and never wait: that lane is lossy, a reader that falls more than
//!   [`RING_SLOTS`] frames behind is lapped and counts it ([`RingStats::lapped`]), the writer is
//!   never paced. A **stream-class** frame goes on the ring's second lane, a *reliable* one: 32 slots
//!   of 131,081 octets, a frame of at most [`STREAM_FRAME_MAX`], the writer held back by its slowest
//!   live reader (`send_side` waits for room; `forward_side` is [`Full`](SideRefused::Full) when
//!   there is none). A reader that does not read it for 2 s is demoted for 60 s, doubling to an
//!   hour, counted ([`RingStats::readers_demoted`]), and told it lost frames
//!   ([`StreamItem::Gap`]); the others flow. The class bit of a frame (octet 1, `0x10`) must be its
//!   lane's: a frame whose bit says the other lane is [`Malformed`](SideRefused::Malformed) at the
//!   writer, and dropped and counted at a reader ([`RingStats::malformed`]). NDN packets never travel
//!   on a ring: `send_bytes` is refused.
//! * **A reader is receive-only, and cannot forge.** It maps the ring's data region read-only: the
//!   region is a sealed memfd (`F_SEAL_FUTURE_WRITE`, `F_SEAL_SHRINK`, `F_SEAL_GROW`), so no
//!   writable mapping, `write(2)` or `ftruncate` of it succeeds through *any* descriptor of it
//!   (a `/proc/self/fd/N` reopen with `O_RDWR` included) — this holds against a reader of the
//!   **same uid** too. A reader owns only a registry page of its own (it can neither write the
//!   other readers' wake flags nor reach the header a later attach reads, and no reader can
//!   shrink a region under the writer), and its face carries nothing out
//!   ([`side_frame_max`](Transport::side_frame_max) is 0). A frame is what the writer's process
//!   wrote, so a local reader needs no per-frame signature to know where a frame came from.
//!   *Not Linux:* there is no `memfd` sealing; the data fd is an `O_RDONLY` open of a `0o600`
//!   object, which keeps readers of other uids from writing the ring, and a same-uid process that
//!   can reopen the object read-write is not stopped.
//! * **Exact-size frames.** A frame is published with its own length and read with it: no padding,
//!   no `Name`/`Data` dressing.
//! * **End of stream.** The writer's drop publishes a one-octet frame (`0x00`, [`EOS`]); a channel
//!   frame has at least [`CHANNEL_FRAME_MIN`] (36) octets, so the two are told apart by length
//!   alone. A reader that reads it ends: [`recv_bytes`](Transport::recv_bytes) answers
//!   [`FaceError::Closed`] and [`RingFace::ended_cleanly`] says the writer ended, rather than
//!   died (the ring's wake pipe closing without it). Any other frame that is not a channel frame
//!   (not marked, or shorter than 36 octets) is dropped and counted ([`RingStats::malformed`]):
//!   it never reaches the forwarder's NDN pipeline.
//! * **Who may attach.** The ring is found by a control socket in `$XDG_RUNTIME_DIR/ndn/ring/`
//!   (a directory only its owner can open, made `0700` if absent; [`ring_dir`](crate::ring_dir)),
//!   named by [`rendezvous_token`] of the ring's name, and the handoff of its fds is gated by
//!   [`capability_token`], which binds a 32-octet secret (it travels inside the channel's sealed
//!   session record, so only its audience holds it) to the name. A client that does not hold the
//!   secret fails the mutual authentication and learns nothing, and a producer that does not
//!   hold it fails the client's check. **Only the ring owner's own user attaches** by default: the
//!   owner reads `SO_PEERCRED` of every connection it hands descriptors to and refuses another uid,
//!   whatever it proved. **`XDG_RUNTIME_DIR` unset, relative, a
//!   symlink, owned by another user or open to group or others is a refusal**
//!   ([`RingError::RuntimeDir`]), never a fallback to `/tmp`.
//! * **One relay slot.** A reader that proves a second secret, the **relay secret**
//!   ([`RingFace::attach_relay`]), holds the ring's relay slot: the forwarder that carries the ring
//!   to links, whose declared waits the writer does not count as a stall. The proof is a second
//!   mutual authentication on fresh nonces over the control socket (the secret never crosses it), so
//!   it cannot be replayed and a forged owner cannot make a forwarder believe it. A second relay is
//!   [`Declined`](RingError::Declined). The relay slot's reader is also the **source face** of the
//!   ring's route in the forwarder's side table (SHAPES-RING §5.4): it carries an `UP` record out
//!   ([`side_frame_max`](Transport::side_frame_max) 46, the datagram class only) and takes it by
//!   writing its own page: a `Keep` advances `keeps`, an `Unsub` is counted, the forwarder's
//!   [`side_feedback`](Transport::side_feedback) becomes the datagram `hold` and the `sink_limit`;
//!   every other frame it is handed is refused. The ring's owner reads those words of the relay
//!   slot alone ([`RingFace::relay_view`], [`RelayView`]); the words and why the datagram hold has a
//!   word of its own are in `relay_words.rs`.
//!
//! The handoff protocol, the ring and its mutual authentication are `spsc.rs`'s, unchanged. The
//! rendezvous, capability and exclusive-bind helpers (`rendezvous_token`, `capability_token`,
//! `bind_exclusive`, `sealed_geometry`, the attach retry) are this file's, labelled
//! `ndn-channel\0…`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_transport::side_header::MIN_FRAME_LEN;
use ndn_transport::{
    FaceError, FaceId, FaceKind, SIDE_MARKER, SideClass, SideFeedback, SideHeader, SideKind,
    SideRefused, Transport, UpOp, UpRecord,
};

use crate::ShmError;
use crate::ring_dir::{RING_LEAF, RingDir, RingDirError, SocketName};
#[cfg(test)]
use crate::spsc::connect_broadcast_handoff;
use crate::spsc::{
    BroadcastReader, BroadcastWriter, RELAY_SLOT_TAKEN, RING_WATCHDOG, RingAccess, RingRole,
    RingTiming, STREAM_FRAME_MAX, ShmToken, StreamItem, StreamRefusal,
    connect_broadcast_handoff_as, serve_broadcast_handoff,
};

/// Slots in a ring: a reader that falls this many frames behind is lapped.
pub const RING_SLOTS: u32 = 256;

/// Readers one ring serves at a time. A reader that leaves (its end of the wakeup pipe closes)
/// frees its place, so a ring serves any number of readers over its life; when all places are held
/// by live readers an attach is [`Declined`](RingError::Declined) with that reason.
pub const RING_READERS: u32 = 32;

/// Octets a slot has beyond the longest frame (the ring's own bookkeeping per slot is separate).
pub const RING_SLOT_HEADROOM: usize = 256;

/// The longest frame a ring can be offered for: 256 slots of it stay within the ring's mapping
/// bound.
pub const RING_FRAME_MAX: usize = 1 << 20;

/// The one-octet frame the writer publishes when it ends cleanly.
pub const EOS: u8 = 0x00;

/// The fewest octets a channel frame has (docs/specs/channel.md, the frame): a frame this short
/// or shorter than this is not one, and a one-octet frame is [`EOS`].
pub const CHANNEL_FRAME_MIN: usize = 36;

/// Attach attempts: a reader that finds the control socket bound but not yet accepting (the
/// writer's process is starting) tries this many times, [`ATTACH_PAUSE`] apart.
pub const ATTACH_TRIES: u32 = 100;

/// The pause between attach attempts.
pub const ATTACH_PAUSE: Duration = Duration::from_millis(20);

/// How many frames a reader's receive call skips (malformed, wrong class, a gap) before it yields to
/// the runtime: a writer that publishes nothing but frames the face drops must not hold the reader's
/// task, and with it a cancel or a face removal, for as long as it floods. Every skipped frame is
/// counted.
const SKIPS_PER_TURN: u32 = 16;

/// The longest a reader's `recv_bytes` holds back the ring's end for the stream lane to be read to its
/// end (see `closed_after_stream`): the forwarder's stream task may wait for a sink's room, and a
/// reader that never reads the lane must not keep the face open for ever.
const STREAM_DRAIN_WAIT: Duration = Duration::from_secs(2);

/// File descriptors the **writer's end** of a ring holds, at most: the two sealed lane regions it
/// hands out, the ring's wake and room eventfds, the room waiter's clone (made at the first wait on
/// the room eventfd), the control socket's listener and the socket directory: 7. Each reader in place
/// holds [`FDS_PER_RING_PLACE`] more on this end. A host that offers rings and a forwarder that binds
/// them cap what they hold by `RLIMIT_NOFILE` with these (the 1 GiB [`RingBudget`] counts octets of
/// address space, never descriptors): an in-process ring with the forwarder's relay reader costs
/// `FDS_PER_RING_WRITER + FDS_PER_RING_PLACE + FDS_PER_RING_READER` = 11, and each audience reader of
/// it, in any process, 1 more on the writer's side.
pub const FDS_PER_RING_WRITER: usize = 7;

/// File descriptors a **reader's end** of a ring holds: the wake eventfd, the room eventfd and the
/// liveness link. (Its regions are mapped and their descriptors closed.)
pub const FDS_PER_RING_READER: usize = 3;

/// File descriptors the writer's end holds for each reader in place: the writer's end of its liveness
/// link.
pub const FDS_PER_RING_PLACE: usize = 1;

/// The secret a ring's attach is gated by: 32 octets from a CSPRNG, one per ring.
pub type RingSecret = [u8; 32];

/// How much ring capacity a host (a process that offers rings) may hold at once: 1 GiB. A ring's
/// capacity is what its two lanes map (about 2.4 MB for the datagram lane of a 9,000-octet channel
/// frame and 4.1 MB for the stream lane); the regions are sparse, so what is resident is only what
/// frames touched.
pub const RING_BUDGET: u64 = 1 << 30;

/// A host's budget of ring capacity: every ring a host offers holds a lease on its capacity until its
/// writer end drops, and a ring that would take the host past its limit is refused
/// ([`RingError::BudgetSpent`]).
///
/// **What it does not count.** The lease is returned at the writer's drop, **not at the last
/// unmap**: the lanes are memfds, and a reader that stays attached (a same-user process that holds
/// the audience secret and never leaves) keeps them mapped, and so charged to the host's memory
/// cgroup, after the lease is back and the host has offered more. The budget is also **bytes of
/// address space and never file descriptors**: a ring costs [`FDS_PER_RING_WRITER`] on the writer
/// and [`FDS_PER_RING_PLACE`] more for each reader in place, a reader [`FDS_PER_RING_READER`]
/// ([`RingFace::fds_held`] is the live count); a host and a forwarder cap the rings they hold by
/// `RLIMIT_NOFILE` with those numbers. Both are residuals of the same-user model (an audience
/// secret holder is the owner's own user), not defended.
#[derive(Debug)]
pub struct RingBudget {
    limit: u64,
    used: AtomicU64,
}

impl RingBudget {
    /// A budget of `limit` octets of ring capacity.
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicU64::new(0),
        })
    }

    /// The budget of this process as a host of rings: [`RING_BUDGET`].
    pub fn host() -> &'static Arc<RingBudget> {
        static HOST: std::sync::LazyLock<Arc<RingBudget>> =
            std::sync::LazyLock::new(|| RingBudget::new(RING_BUDGET));
        &HOST
    }

    /// Octets of capacity held now.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// The most capacity the budget lets rings hold.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Take `bytes` of capacity, or say the budget is spent.
    fn reserve(self: &Arc<Self>, bytes: u64) -> Result<BudgetLease, RingError> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let after = used.saturating_add(bytes);
            if after > self.limit {
                return Err(RingError::BudgetSpent {
                    used,
                    limit: self.limit,
                    asked: bytes,
                });
            }
            match self
                .used
                .compare_exchange(used, after, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Ok(BudgetLease {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(now) => used = now,
            }
        }
    }
}

/// Capacity held on a [`RingBudget`] by one ring, given back when the ring goes.
struct BudgetLease {
    budget: Arc<RingBudget>,
    bytes: u64,
}

impl Drop for BudgetLease {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

const RENDEZVOUS_LABEL: &[u8] = b"ndn-channel\x00rendezvous\x00";
const CAPABILITY_LABEL: &[u8] = b"ndn-channel\x00capability\x00";
const RELAY_LABEL: &[u8] = b"ndn-channel\x00relay\x00";

/// Why a ring was not offered or attached, and what to do.
#[derive(Debug, thiserror::Error)]
pub enum RingError {
    /// No control socket of the ring's name is served on this host.
    #[error(
        "no ring of this name is served on this host (no live listener at {0}): the sender is on \
         another host or has ended; use the link carriers"
    )]
    NotHere(PathBuf),
    /// Another live process serves the name.
    #[error(
        "a live process already serves this ring name ({0}): a ring is offered once per channel; \
         the channel id is random, so this is a second offer of the same channel"
    )]
    AlreadyServed(PathBuf),
    /// The two ends do not share the secret.
    #[error(
        "the ring's owner and this process do not share the ring's secret (mutual authentication \
         failed): attach with the secret from the channel's session record; a different process \
         may have taken the ring's name"
    )]
    Refused,
    /// The ring's relay slot is held by another forwarder: one forwarder per ring carries it to
    /// links, and a second is refused by the owner. A kind of its own so that a caller maps it
    /// without reading the owner's words.
    #[error(
        "the ring's relay slot is taken by another forwarder: one forwarder per ring carries it to \
         links; stop the other, or attach as an audience reader"
    )]
    RelaySlotTaken,
    /// The ring's owner had no place for this reader, or could not set one up: it said why.
    #[error("the ring's owner declined the attach: {0}")]
    Declined(String),
    /// The ring was found but gave no ring: its control socket did not answer within
    /// [`HANDSHAKE_TIMEOUT`](crate::spsc::HANDSHAKE_TIMEOUT), or would not hand its fds over
    /// within [`ATTACH_TRIES`] tries.
    #[error(
        "the ring accepted no attach in {ms} ms ({last}): the sender's process is not serving \
         it; try again, or use the link carriers"
    )]
    NotServing {
        /// Milliseconds spent trying.
        ms: u128,
        /// The last error.
        last: String,
    },
    /// The frame limit asked of a ring is unusable.
    #[error(
        "a ring takes frames of {min} to {max} octets and {asked} was asked: use the carrier's \
         frame limit"
    )]
    FrameMax {
        /// The frame limit asked.
        asked: usize,
        /// The least.
        min: usize,
        /// The most.
        max: usize,
    },
    /// The host holds as many rings as its budget of capacity allows.
    #[error(
        "the host's ring budget is spent: {used} of {limit} octets of ring capacity are in use and \
         this ring needs {asked}: close channels, or raise the host's ring budget \
         (RingBudget::new, RingHostConfig::budget)"
    )]
    BudgetSpent {
        /// Octets of ring capacity held now.
        used: u64,
        /// The budget.
        limit: u64,
        /// What the ring asked for.
        asked: u64,
    },
    /// The directory the ring's control socket lives in cannot be used.
    #[error("the ring's socket directory cannot be used: {0}")]
    RuntimeDir(#[from] RingDirError),
    /// The ring's shared memory.
    #[error("shm: {0}")]
    Shm(#[from] ShmError),
    /// The control socket.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// What a ring face counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingStats {
    /// Frames the writer published (writer), or the ring's own count of them (reader).
    pub published: u64,
    /// Frames the reader handed to the forwarder.
    pub received: u64,
    /// Frames the reader lost because the writer lapped it.
    pub lapped: u64,
    /// Frames the reader dropped because they were not channel frames.
    pub malformed: u64,
    /// Frames the writer refused because the frame's class bit named the other lane than the one
    /// it was sent on.
    pub class_refused: u64,
    /// `write(2)` calls the writer made to wake readers (writer): at most one per wave of
    /// parkings, however many frames the wave covers.
    pub wakes: u64,
    /// Wakes that found nothing to read (reader): a flood of writes to the ring's eventfd by
    /// another reader of the ring, or a stale edge. 64 in a row inside 10 ms make this reader
    /// poll on a 1 ms timer for 100 ms.
    pub spurious_wakes: u64,
    /// Times the next slot was found left mid-write for longer than a live writer takes (reader).
    pub stuck_slots: u64,
    /// Stream-lane frames the writer published.
    pub stream_published: u64,
    /// Stream-lane frames the reader handed on.
    pub stream_received: u64,
    /// Stream-lane frames the reader lost because it was demoted and the writer went round it.
    pub stream_missed: u64,
    /// Readers the writer demoted over the ring's life (writer).
    pub readers_demoted: u64,
}

/// The token a ring is **found** by: the control socket's path derives from it. Anyone who knows
/// the ring's name can find (not attach to) the ring.
pub fn rendezvous_token(ring: &Name) -> ShmToken {
    sha256_parts(&[RENDEZVOUS_LABEL, &ring.encode_to_tlv()])
}

/// The token a ring's attach is **gated** by: bound to the ring's name (a secret cannot be lifted
/// to another ring) and domain-separated from [`rendezvous_token`].
pub fn capability_token(ring: &Name, secret: &[u8]) -> ShmToken {
    sha256_parts(&[CAPABILITY_LABEL, &ring.encode_to_tlv(), secret])
}

/// The token the **relay slot** of a ring is gated by: bound to the ring's name and domain-separated
/// from [`capability_token`] and [`rendezvous_token`], so the audience secret proves nothing about it.
pub fn relay_capability_token(ring: &Name, relay_secret: &[u8]) -> ShmToken {
    sha256_parts(&[RELAY_LABEL, &ring.encode_to_tlv(), relay_secret])
}

fn sha256_parts(parts: &[&[u8]]) -> ShmToken {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let mut t = [0u8; 32];
    t.copy_from_slice(&h.finalize());
    t
}

/// The name of a ring's control socket inside the ring directory: 64 bits of the hash of its
/// rendezvous token, which the ring's name gives and its secret is not part of.
fn socket_name(ring: &Name) -> SocketName {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(rendezvous_token(ring));
    let mut name = String::with_capacity(21);
    for b in &digest[..8] {
        let _ = write!(name, "{b:02x}");
    }
    name.push_str(".sock");
    SocketName::new(name).expect("16 hex digits and `.sock` are one plain file name")
}

/// Where a ring named `ring` is served on this host: `$XDG_RUNTIME_DIR/ndn/ring/<hash>.sock`. The
/// directory is made (`0700`) if it is absent. [`RuntimeDir`](RingError::RuntimeDir) when it
/// cannot be made safe.
pub fn control_path(ring: &Name) -> Result<PathBuf, RingError> {
    let dir = RingDir::open(RING_LEAF, true)?.expect("created when absent");
    Ok(dir.shown_path(&socket_name(ring)))
}

/// Whether a ring named `ring` is served on this host now: its control socket exists (a stale
/// one, left by a crashed writer, exists too and refuses the attach). Nothing is created.
pub fn served_here(ring: &Name) -> Result<bool, RingError> {
    Ok(RingDir::open(RING_LEAF, false)?.is_some_and(|dir| dir.has(&socket_name(ring))))
}

/// The ring's geometry for frames of at most `frame_max` octets: [`RING_SLOTS`] slots of
/// `frame_max` + [`RING_SLOT_HEADROOM`] octets. Returns `(capacity, slot_size)`.
pub fn sealed_geometry(frame_max: usize) -> (u32, u32) {
    (RING_SLOTS, (frame_max + RING_SLOT_HEADROOM) as u32)
}

/// Bind a writer's control socket `name` in `dir` **exclusively**: refuse to hijack a live owner. If
/// the name is in use it is probed: a live listener is an error (the name is served), a stale socket
/// (no listener, a crashed writer's) is reclaimed. The probe is bounded (one second): a listener
/// whose backlog is full is live. The listener does not count the probe's connect-and-close as an
/// unauthorized attempt. The socket is made `0600`.
pub fn bind_exclusive(
    dir: &RingDir,
    name: &SocketName,
) -> Result<tokio::net::UnixListener, RingError> {
    let path = dir.socket_path(name);
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            // What is there now: a stale socket is removed only if it is still this one after the
            // probe, never a live successor's that was bound meanwhile.
            let seen = dir.ino(name);
            let probe = crate::spsc::connect_bounded(&path, std::time::Instant::now() + PROBE_WAIT);
            match probe {
                Ok(_) => return Err(RingError::AlreadyServed(dir.shown_path(name))),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(RingError::AlreadyServed(dir.shown_path(name)));
                }
                Err(_) => {}
            }
            if let Some(seen) = seen {
                dir.remove_if(name, seen);
            }
            tokio::net::UnixListener::bind(&path).map_err(RingError::Io)?
        }
        Err(e) => return Err(RingError::Io(e)),
    };
    dir.private_socket(name)?;
    Ok(listener)
}

/// How long [`bind_exclusive`] waits for a socket already at the path to accept its probe.
const PROBE_WAIT: Duration = Duration::from_secs(1);

// The writer end holds the ring's tasks and lease; a reader's is smaller. One of each per face.
#[allow(clippy::large_enum_variant)]
enum End {
    Writer {
        ring: Arc<BroadcastWriter>,
        frame_max: usize,
        serve: tokio::task::JoinHandle<()>,
        /// Looks at the readers every [`RING_WATCHDOG`]: demotes, re-admits, drops those that left.
        watchdog: tokio::task::JoinHandle<()>,
        /// The ring directory the control socket was bound in, and its name there: the socket is
        /// removed from it when the face ends.
        dir: RingDir,
        sock: SocketName,
        /// The inode of the socket this ring bound: only that one is removed when the face ends.
        ino: Option<u64>,
        /// The capacity this ring holds on its host's budget: returned when the writer drops, not
        /// when the last reader unmaps (see [`RingBudget`]).
        _lease: BudgetLease,
        /// Whether the ring has a relay slot ([`RingConfig::relay_secret`] was set).
        relay: bool,
    },
    Reader {
        reader: BroadcastReader,
    },
}

/// One end of a channel ring as a face. See the [module](self).
pub struct RingFace {
    id: FaceId,
    end: End,
    /// Published (writer) or handed over (reader).
    counted: AtomicU64,
    /// Stream-lane frames handed over (reader).
    stream_counted: AtomicU64,
    malformed: AtomicU64,
    class_refused: AtomicU64,
    ended: AtomicBool,
    clean: AtomicBool,
    /// The stream lane ended (reader).
    stream_ended: AtomicBool,
    /// The stream lane has been asked for (reader): someone reads it.
    stream_polled: AtomicBool,
    /// Woken when the stream lane has been read to its end (reader).
    stream_done: tokio::sync::Notify,
    /// The datagram lane is over: the writer's end-of-stream frame came, or the writer died (reader).
    lane_over: AtomicBool,
}

/// What a ring's owner sets beyond its name, its secret and its frame limit.
#[derive(Clone)]
pub struct RingConfig {
    /// The flow-control clocks readers of the stream lane are held to.
    pub timing: RingTiming,
    /// The host's budget of ring capacity this ring takes a lease on. A ring that would take the
    /// host past it is [`BudgetSpent`](RingError::BudgetSpent).
    pub budget: Arc<RingBudget>,
    /// The ring's relay secret: whoever proves it ([`RingFace::attach_relay`]) holds the ring's one
    /// relay slot. `None`: the ring has no relay slot.
    pub relay_secret: Option<RingSecret>,
}

impl std::fmt::Debug for RingConfig {
    /// Everything but the relay secret, which is shown as present or absent and never as itself.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingConfig")
            .field("timing", &self.timing)
            .field("budget", &self.budget)
            .field(
                "relay_secret",
                &self.relay_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Default for RingConfig {
    /// [`RingTiming::default`], this process's [`RingBudget::host`], no relay slot, the owner's own
    /// user only.
    fn default() -> Self {
        Self {
            timing: RingTiming::default(),
            budget: Arc::clone(RingBudget::host()),
            relay_secret: None,
        }
    }
}

impl RingFace {
    /// Offer a ring named `ring` for datagram frames of at most `frame_max` octets, gated by `secret`:
    /// bind its control socket exclusively and serve the handoff to every reader of the owner's user
    /// that proves the secret (up to [`RING_READERS`]). Must run within a Tokio runtime. The returned
    /// face is the writer. The ring's capacity is held on this process's [`RingBudget::host`], its
    /// readers are held to the clocks of [`RingTiming::default`] and it has no relay slot;
    /// [`offer_with`](Self::offer_with) says others.
    pub async fn offer(
        id: FaceId,
        ring: &Name,
        secret: &RingSecret,
        frame_max: usize,
    ) -> Result<Self, RingError> {
        Self::offer_with(id, ring, secret, frame_max, &RingConfig::default()).await
    }

    /// [`offer`](Self::offer) with a [`RingConfig`]. The control socket is bound in
    /// `$XDG_RUNTIME_DIR/ndn/ring/`, which is made `0700` if absent and is
    /// [refused](RingError::RuntimeDir) if it cannot be made safe.
    pub async fn offer_with(
        id: FaceId,
        ring: &Name,
        secret: &RingSecret,
        frame_max: usize,
        config: &RingConfig,
    ) -> Result<Self, RingError> {
        if !(CHANNEL_FRAME_MIN..=RING_FRAME_MAX).contains(&frame_max) {
            return Err(RingError::FrameMax {
                asked: frame_max,
                min: CHANNEL_FRAME_MIN,
                max: RING_FRAME_MAX,
            });
        }
        let (capacity, slot_size) = sealed_geometry(frame_max);
        let dir = RingDir::open(RING_LEAF, true)?.expect("created when absent");
        let lease = config
            .budget
            .reserve(BroadcastWriter::capacity_bytes(capacity, slot_size) as u64)?;
        let writer = Arc::new(BroadcastWriter::create_with(
            capacity,
            slot_size,
            RING_READERS,
            config.timing,
        )?);
        let sock = socket_name(ring);
        let listener = bind_exclusive(&dir, &sock)?;
        let ino = dir.ino(&sock);
        let capability = capability_token(ring, secret);
        let access = RingAccess {
            relay: config
                .relay_secret
                .as_ref()
                .map(|s| relay_capability_token(ring, s)),
        };
        let serving = Arc::clone(&writer);
        let serve = tokio::spawn(async move {
            let _ = serve_broadcast_handoff(listener, capability, serving, access).await;
        });
        let watching = Arc::clone(&writer);
        let watchdog = tokio::spawn(async move {
            let mut tick = tokio::time::interval(RING_WATCHDOG);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                watching.watchdog_tick();
            }
        });
        Ok(Self::new(
            id,
            End::Writer {
                ring: writer,
                frame_max,
                serve,
                watchdog,
                dir,
                sock,
                ino,
                _lease: lease,
                relay: config.relay_secret.is_some(),
            },
        ))
    }

    /// Attach to the ring named `ring` served on this host, proving `secret`. A reader sees the
    /// frames published after it attached, not the ones before (the ring is lossy and keeps no
    /// backlog for a reader to catch up from). Must run within a Tokio runtime.
    ///
    /// [`NotHere`](RingError::NotHere) at once when no control socket of that name exists: a
    /// receiver attaches iff the ring is served on this host. A bound socket that is not yet
    /// accepting is retried [`ATTACH_TRIES`] times, [`ATTACH_PAUSE`] apart, off the runtime's
    /// threads; a failed authentication ([`Refused`](RingError::Refused)) is final at once, and so
    /// is an owner that answers nothing within [`HANDSHAKE_TIMEOUT`](crate::spsc::HANDSHAKE_TIMEOUT)
    /// ([`NotServing`](RingError::NotServing), which says so) — an attach never waits for ever on a
    /// silent socket — and an owner with no place for the reader, or that serves another user only
    /// ([`Declined`](RingError::Declined), with its reason).
    pub async fn attach(id: FaceId, ring: &Name, secret: &[u8]) -> Result<Self, RingError> {
        Self::attach_as(id, ring, secret, None, false).await
    }

    /// [`attach`](Self::attach) as the **holder's witness** of an attached app's ring (SHAPES-RING
    /// §6.5): an audience reader the writer does not count as an attach
    /// ([`RingRole::Witness`]), so the welcome gate does not take it for a receiver that came.
    pub async fn attach_witness(id: FaceId, ring: &Name, secret: &[u8]) -> Result<Self, RingError> {
        Self::attach_as(id, ring, secret, None, true).await
    }

    /// [`attach`](Self::attach) as the ring's **relay**: the forwarder that carries the ring to
    /// links. Besides `secret` it proves `relay_secret`, the secret the ring was offered with
    /// ([`RingConfig::relay_secret`]), in a second mutual authentication: the owner proves it too,
    /// so a process that merely holds the audience secret cannot pass as the ring's owner. At most
    /// one live reader holds the relay slot: a second is [`Declined`](RingError::Declined).
    pub async fn attach_relay(
        id: FaceId,
        ring: &Name,
        secret: &[u8],
        relay_secret: &[u8],
    ) -> Result<Self, RingError> {
        Self::attach_as(
            id,
            ring,
            secret,
            Some(Zeroizing::new(relay_capability_token(ring, relay_secret))),
            false,
        )
        .await
    }

    async fn attach_as(
        id: FaceId,
        ring: &Name,
        secret: &[u8],
        relay: Option<Zeroizing<ShmToken>>,
        witness: bool,
    ) -> Result<Self, RingError> {
        let sock = socket_name(ring);
        let dir = match RingDir::open(RING_LEAF, false)? {
            Some(dir) if dir.has(&sock) => dir,
            Some(dir) => return Err(RingError::NotHere(dir.shown_path(&sock))),
            // No ring has ever been offered here: the directory is not made for a reader.
            None => {
                let shown = std::env::var_os("XDG_RUNTIME_DIR")
                    .map_or_else(PathBuf::new, PathBuf::from)
                    .join("ndn/ring")
                    .join(sock.as_str());
                return Err(RingError::NotHere(shown));
            }
        };
        let path = dir.socket_path(&sock);
        let capability = Zeroizing::new(capability_token(ring, secret));
        let started = std::time::Instant::now();
        let mut tried = 0u32;
        let fds = loop {
            let (p, cap, rel) = (path.clone(), capability.clone(), relay.clone());
            let attempt = tokio::task::spawn_blocking(move || {
                connect_broadcast_handoff_as(&p, &cap, rel.as_deref(), witness)
            })
            .await
            .map_err(|e| RingError::Io(std::io::Error::other(format!("join: {e}"))))?;
            match attempt {
                Ok(parts) => break parts,
                Err(ShmError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(RingError::Refused);
                }
                Err(ShmError::Refused(why)) if why == RELAY_SLOT_TAKEN => {
                    return Err(RingError::RelaySlotTaken);
                }
                Err(ShmError::Refused(why)) => return Err(RingError::Declined(why)),
                Err(ShmError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(RingError::NotServing {
                        ms: started.elapsed().as_millis(),
                        last: e.to_string(),
                    });
                }
                Err(_) if tried + 1 < ATTACH_TRIES => {
                    tried += 1;
                    tokio::time::sleep(ATTACH_PAUSE).await;
                }
                Err(ShmError::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    return Err(RingError::NotHere(dir.shown_path(&sock)));
                }
                Err(e) => {
                    return Err(RingError::NotServing {
                        ms: started.elapsed().as_millis(),
                        last: e.to_string(),
                    });
                }
            }
        };
        let reader = BroadcastReader::from_fds(fds)?;
        Ok(Self::new(id, End::Reader { reader }))
    }

    fn new(id: FaceId, end: End) -> Self {
        Self {
            id,
            end,
            counted: AtomicU64::new(0),
            stream_counted: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            class_refused: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            clean: AtomicBool::new(false),
            stream_ended: AtomicBool::new(false),
            stream_polled: AtomicBool::new(false),
            stream_done: tokio::sync::Notify::new(),
            lane_over: AtomicBool::new(false),
        }
    }

    /// What this end counted.
    pub fn stats(&self) -> RingStats {
        let mut s = RingStats {
            malformed: self.malformed.load(Ordering::Relaxed),
            class_refused: self.class_refused.load(Ordering::Relaxed),
            ..RingStats::default()
        };
        match &self.end {
            End::Writer { ring, .. } => {
                s.published = ring.published();
                s.wakes = ring.wakes();
                s.stream_published = ring.stream_published();
                s.readers_demoted = ring.readers_demoted();
            }
            End::Reader { reader } => {
                s.published = reader.published();
                s.received = self.counted.load(Ordering::Relaxed);
                s.lapped = reader.dropped();
                s.spurious_wakes = reader.spurious_wakes();
                s.stuck_slots = reader.stuck_slots();
                s.stream_published = reader.stream_published();
                s.stream_received = self.stream_counted.load(Ordering::Relaxed);
                s.stream_missed = reader.stream_missed();
            }
        }
        s
    }

    /// Whether this is the writer's end.
    pub fn is_writer(&self) -> bool {
        matches!(self.end, End::Writer { .. })
    }

    /// The role a reader holds in its ring: the audience, or the relay slot's forwarder. `None` on
    /// a writer.
    pub fn role(&self) -> Option<RingRole> {
        match &self.end {
            End::Reader { reader } => Some(reader.role()),
            End::Writer { .. } => None,
        }
    }

    /// Fix how many looks a reader makes before it parks on the ring's eventfd, in place of the
    /// adaptive rule (no effect on a writer). See [`BroadcastReader::set_spin`].
    pub fn set_reader_spin(&self, looks: u32) {
        if let End::Reader { reader } = &self.end {
            reader.set_spin(looks);
        }
    }

    /// Return a reader to the adaptive spin (the default): long while frames arrive close
    /// together, 64 looks when they stop. See [`BroadcastReader::set_adaptive_spin`].
    pub fn set_reader_spin_adaptive(&self) {
        if let End::Reader { reader } = &self.end {
            reader.set_adaptive_spin();
        }
    }

    /// The readers the writer has handed the ring to (0 on a reader).
    pub fn readers(&self) -> usize {
        match &self.end {
            End::Writer { ring, .. } => ring.consumer_count(),
            End::Reader { .. } => 0,
        }
    }

    /// Whether a reader has seen the ring end, and whether the writer ended it by its
    /// end-of-stream frame (`Some(true)`) or died without one (`Some(false)`); `None` while the
    /// ring lives.
    pub fn ended_cleanly(&self) -> Option<bool> {
        self.ended
            .load(Ordering::Acquire)
            .then(|| self.clean.load(Ordering::Relaxed))
    }

    /// Every refusal the side path and the ring have for `frame` on `class`, and the ring it
    /// is published into.
    fn check(&self, frame: &Bytes, class: SideClass) -> Result<&BroadcastWriter, SideRefused> {
        let End::Writer {
            ring, frame_max, ..
        } = &self.end
        else {
            return Err(SideRefused::NotCarried);
        };
        // A short frame would be read as the end of the stream (one octet) or dropped as
        // malformed (under 36): refuse it here, where the sender can be told.
        if frame.first() != Some(&SIDE_MARKER) || frame.len() < CHANNEL_FRAME_MIN {
            return Err(SideRefused::Malformed);
        }
        // The frame's own class bit is its lane's: a reader drops one that is not.
        if frame_class(frame) != class {
            self.class_refused.fetch_add(1, Ordering::Relaxed);
            return Err(SideRefused::Malformed);
        }
        let max = match class {
            SideClass::Datagram => *frame_max,
            SideClass::Stream => STREAM_FRAME_MAX,
        };
        if frame.len() > max {
            return Err(SideRefused::TooLarge {
                size: frame.len(),
                max,
            });
        }
        Ok(&**ring)
    }

    /// The next item of the ring's stream lane, on a reader: a frame, or the gap a demotion made
    /// (the frames of the stream lane this reader lost, and for how long it is demoted: what a
    /// receive pipeline turns into `Lagged`). The lane's frames come in the order of the writer's
    /// sequences; **taking the next one is the back pressure**: a reader that does not call this holds
    /// the writer for 2 s and is then demoted. `Err(Closed)` once the writer has closed the lane (or
    /// died) and every frame it published has been read. A frame that is not a stream-class channel
    /// frame is dropped and counted ([`RingStats::malformed`]).
    ///
    /// Never completes on a writer.
    pub async fn recv_stream(&self) -> Result<StreamItem, FaceError> {
        let End::Reader { reader } = &self.end else {
            return std::future::pending().await;
        };
        self.stream_polled.store(true, Ordering::Release);
        let mut skipped = 0u32;
        loop {
            if self.stream_ended.load(Ordering::Acquire) {
                return Err(FaceError::Closed);
            }
            match reader.recv_stream().await {
                None => {
                    self.stream_ended.store(true, Ordering::Release);
                    self.stream_done.notify_waiters();
                    return Err(FaceError::Closed);
                }
                Some(StreamItem::Gap(g)) => return Ok(StreamItem::Gap(g)),
                Some(StreamItem::Frame(frame)) => {
                    if is_channel_frame(&frame, SideClass::Stream) {
                        self.stream_counted.fetch_add(1, Ordering::Relaxed);
                        return Ok(StreamItem::Frame(frame));
                    }
                    self.malformed.fetch_add(1, Ordering::Relaxed);
                    skipped += 1;
                    if skipped >= SKIPS_PER_TURN {
                        skipped = 0;
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }

    /// The datagram lane is over (the writer's end-of-stream frame, or the writer died): the ring is
    /// finished for this reader. The forwarder takes [`Closed`](FaceError::Closed) for the face being
    /// gone and stops reading **both** lanes, so the stream lane's frames that are still in the ring
    /// (a message's last frame, an `END`, the checkpoint that lists it) must be read first: this waits
    /// until the stream lane has been read to its end ([`recv_stream`](Self::recv_stream) answered
    /// `Closed`), at most [`STREAM_DRAIN_WAIT`]. It does not wait for a lane nobody reads and that
    /// holds nothing (the host's own reader reads each lane in its own task and ends on its own `END`).
    async fn closed_after_stream(&self) -> Result<Bytes, FaceError> {
        if let End::Reader { reader } = &self.end {
            let unread = reader.stream_published() > reader.stream_cursor();
            if !self.stream_ended.load(Ordering::Acquire)
                && (self.stream_polled.load(Ordering::Acquire) || unread)
            {
                let done = self.stream_done.notified();
                let mut done = std::pin::pin!(done);
                // Registered before the flag is read, so an end that lands between them wakes it.
                done.as_mut().enable();
                if !self.stream_ended.load(Ordering::Acquire) {
                    let _ = tokio::time::timeout(STREAM_DRAIN_WAIT, done).await;
                }
            }
        }
        self.ended.store(true, Ordering::Release);
        Err(FaceError::Closed)
    }

    /// The writer's publish on the datagram lane: every refusal the side path has, and the ring's own.
    fn publish(&self, frame: &Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.check(frame, class)?.publish(frame);
        Ok(())
    }

    /// Publish a datagram frame **without announcing it**: the combining writer's pass publishes
    /// its frames this way and calls [`flush`](Self::flush) once after the last. A frame published
    /// this way and never flushed is announced by the next ordinary publish
    /// ([`forward_side`](Transport::forward_side)), so a caller that forgets `flush` leaves no frame
    /// unannounced for longer than until the next frame.
    pub fn forward_side_deferred(&self, frame: Bytes) -> Result<(), SideRefused> {
        self.check(&frame, SideClass::Datagram)?
            .publish_deferred(&frame);
        Ok(())
    }

    /// Announce what [`forward_side_deferred`](Self::forward_side_deferred) published: one
    /// `write(2)` at most, however many frames the pass held.
    pub fn flush(&self) {
        if let End::Writer { ring, .. } = &self.end {
            ring.notify();
        }
    }

    /// Publish datagram frames as one batch: the tail stored once per run of up to 128, one
    /// announce per run. Every frame is checked first and **none is published** if any is
    /// refused. Returns the frames published.
    pub fn forward_side_batch(&self, frames: &[Bytes]) -> Result<usize, SideRefused> {
        let mut ring = None;
        for f in frames {
            ring = Some(self.check(f, SideClass::Datagram)?);
        }
        Ok(ring.map_or(0, |r| r.publish_batch(frames)))
    }
}

impl RingFace {
    /// The writer's view of the ring's **relay slot** (what [`RelayView`] reads): `Some` on the
    /// writer of a ring offered with a relay secret ([`RingConfig::relay_secret`]), `None` on a
    /// reader and on a ring that has no relay slot.
    pub fn relay_view(&self) -> Option<RelayView> {
        match &self.end {
            End::Writer {
                ring, relay: true, ..
            } => Some(RelayView {
                ring: Arc::clone(ring),
            }),
            _ => None,
        }
    }

    /// File descriptors this end holds now, for a host's or a forwarder's `RLIMIT_NOFILE` check: a
    /// reader holds [`FDS_PER_RING_READER`]; a writer holds the ring's lane regions, its eventfds and
    /// its control socket (up to [`FDS_PER_RING_WRITER`]) and [`FDS_PER_RING_PLACE`] for each reader
    /// in place. Regions that are mapped hold none; the descriptors of a hand-over in progress are
    /// transient and not counted.
    pub fn fds_held(&self) -> usize {
        match &self.end {
            // The control socket's listener and the socket directory come with the ring's tasks.
            End::Writer { ring, .. } => ring.fds_held() + 2,
            End::Reader { .. } => FDS_PER_RING_READER,
        }
    }

    /// Audience readers that have attached to the ring over its life (the count the stream lane's
    /// header holds; the relay slot's forwarder is not one): what a sender's welcome gate watches for
    /// a new receiver (§4.3). 0 on a reader.
    pub fn attaches(&self) -> u64 {
        match &self.end {
            End::Writer { ring, .. } => ring.attaches(),
            End::Reader { .. } => 0,
        }
    }

    /// Completes when the relay slot's datagram hold is not set (at once if it is not held): when
    /// the forwarder clears it (an edge on the ring's room eventfd) or it goes stale
    /// ([`RingTiming::hold_fresh`], 2 s). What the carrier's `on_ready` waits for after a datagram
    /// was refused for the hold ([`RelayView::datagram_held`]). On a reader there is no hold, and it
    /// completes at once.
    pub async fn datagram_room(&self) {
        if let End::Writer { ring, .. } = &self.end {
            ring.datagram_room().await;
        }
    }

    /// The relay slot's reader, if this face is one: the end that carries `UP` records out and is
    /// told the forwarder's feedback.
    fn relay_reader(&self) -> Option<&BroadcastReader> {
        match &self.end {
            End::Reader { reader } if reader.role() == RingRole::Relay => Some(reader),
            _ => None,
        }
    }

    /// What the relay reader does with a frame the side table hands it as the route's source: an
    /// `UP` record it takes by writing its page (a `Keep` advances `keeps`, an `Unsub` is counted);
    /// a frame that is not an `UP` record (a `QUERY`, a data frame: an `Ask` channel has no ring) is
    /// [`NotCarried`](SideRefused::NotCarried), and a frame that does not parse as one is
    /// [`Malformed`](SideRefused::Malformed). Nothing a relay reader is handed reaches either lane.
    fn take_up(&self, frame: &Bytes, class: SideClass) -> Result<(), SideRefused> {
        let Some(reader) = self.relay_reader() else {
            return Err(SideRefused::NotCarried);
        };
        if class != SideClass::Datagram {
            return Err(SideRefused::NotCarried);
        }
        if frame.first() != Some(&SIDE_MARKER) {
            return Err(SideRefused::Malformed);
        }
        match SideHeader::parse(frame) {
            Ok(h) if h.kind() == SideKind::Up => {}
            Ok(_) => return Err(SideRefused::NotCarried),
            Err(_) => return Err(SideRefused::Malformed),
        }
        if frame.len() > MIN_FRAME_LEN {
            return Err(SideRefused::TooLarge {
                size: frame.len(),
                max: MIN_FRAME_LEN,
            });
        }
        match UpRecord::parse(frame) {
            Ok(UpRecord { op: UpOp::Keep, .. }) => reader.note_keep(),
            Ok(UpRecord {
                op: UpOp::Unsub, ..
            }) => reader.note_unsub(),
            Err(_) => return Err(SideRefused::Malformed),
        }
        Ok(())
    }
}

/// The writer's view of a ring's **relay slot** (SHAPES-RING §5.4, §5.5): the words the forwarder
/// that holds the slot writes in its own page, read by the ring's owner. **Only the relay slot's
/// words are read**: an audience reader writes the same offsets in its own page and the writer never
/// looks. Cheap to clone; it keeps the ring alive. With no forwarder in place every word reads as
/// zero / not held.
#[derive(Clone)]
pub struct RelayView {
    ring: Arc<BroadcastWriter>,
}

impl RelayView {
    /// Whether a forwarder holds the relay slot now.
    pub fn attached(&self) -> bool {
        self.ring.relay_attached()
    }

    /// How many times the relay slot has been granted over the ring's life. A new forwarder's words
    /// start at zero, so compare [`keeps`](Self::keeps) and [`unsubs`](Self::unsubs) within one epoch.
    pub fn epoch(&self) -> u64 {
        self.ring.relay_epoch()
    }

    /// `Keep`s that reached the route's source over the ring since the forwarder attached: what the
    /// author's `receiver_added` gate waits to advance (§4.3).
    pub fn keeps(&self) -> u64 {
        self.ring.relay_keeps()
    }

    /// `Unsub`s that reached the route's source over the ring since the forwarder attached.
    pub fn unsubs(&self) -> u64 {
        self.ring.relay_unsubs()
    }

    /// The datagram size every sink of the route takes, as the forwarder last said it
    /// (`SideTable::datagram_limit`); 0 when it has not said. The author sizes its datagrams by it,
    /// never under the table's floor (`SINK_LIMIT_FLOOR`, 1,150).
    pub fn sink_limit(&self) -> usize {
        self.ring.relay_sink_limit() as usize
    }

    /// Whether the relay slot's datagram hold is set and younger than [`RingTiming::hold_fresh`]
    /// (2 s; a stamp in the future is stale): no sink of the route has room for a datagram, so a
    /// carrier refuses `Full` and keeps a `Latest` message pending. A stale hold is ignored: the
    /// lane laps instead.
    pub fn datagram_held(&self) -> bool {
        self.ring.relay_datagram_held()
    }

    /// Whether the relay slot declares a stream wait now: the forwarder's stream lane is holding a
    /// frame for room at a sink, so the writer does not run its demotion clock on the forwarder
    /// (the stage 2 `hold` word, set and younger than 2 s). Distinct from
    /// [`datagram_held`](Self::datagram_held).
    pub fn stream_wait_declared(&self) -> bool {
        self.ring.relay_stream_wait_declared()
    }
}

/// What a frame read from a ring is.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// The writer ended.
    Eos,
    /// A channel frame.
    Channel,
    /// Neither.
    Malformed,
}

/// The class a channel frame says it is (octet 1: `ver:3 | class:1 | kind:4`); `frame` has at least
/// two octets.
fn frame_class(frame: &[u8]) -> SideClass {
    if frame[1] & 0x10 == 0 {
        SideClass::Datagram
    } else {
        SideClass::Stream
    }
}

/// Whether `frame`, read from the lane of `class`, is a channel frame of that class: marked, long
/// enough, and its class bit the lane's.
fn is_channel_frame(frame: &[u8], class: SideClass) -> bool {
    frame.first() == Some(&SIDE_MARKER)
        && frame.len() >= CHANNEL_FRAME_MIN
        && frame_class(frame) == class
}

/// Tell the writer's end-of-stream frame from a channel frame of the datagram lane by length alone.
fn classify(frame: &[u8]) -> Read {
    if frame.len() == 1 && frame[0] == EOS {
        Read::Eos
    } else if is_channel_frame(frame, SideClass::Datagram) {
        Read::Channel
    } else {
        Read::Malformed
    }
}

impl Drop for RingFace {
    fn drop(&mut self) {
        if let End::Writer {
            ring,
            serve,
            watchdog,
            dir,
            sock,
            ino,
            ..
        } = &self.end
        {
            // A clean end tells the readers apart from a crash: the stream lane is closed and the
            // datagram lane's last frame is the end-of-stream; then the listener and the watchdog go.
            ring.close_stream();
            ring.publish(&[EOS]);
            serve.abort();
            watchdog.abort();
            if let Some(ino) = ino {
                dir.remove_if(sock, *ino);
            }
        }
    }
}

impl Transport for RingFace {
    fn id(&self) -> FaceId {
        self.id
    }

    fn kind(&self) -> FaceKind {
        FaceKind::Shm
    }

    /// The longest channel frame the writer publishes (the ring's slot less its headroom); on the
    /// relay slot's reader the length of an `UP` record (46); 0 on an audience reader, which
    /// carries nothing out.
    fn side_frame_max(&self) -> usize {
        match &self.end {
            End::Writer { frame_max, .. } => *frame_max,
            End::Reader { reader } if reader.role() == RingRole::Relay => MIN_FRAME_LEN,
            End::Reader { .. } => 0,
        }
    }

    /// Both classes, on a writer: the datagram lane (lossy, never waits) and the stream lane
    /// (reliable, held by its slowest live reader). The relay slot's reader carries the datagram
    /// class only, an `UP` record it takes into its page (§5.4); an audience reader carries nothing
    /// out.
    fn side_carries(&self, class: SideClass) -> bool {
        match &self.end {
            End::Writer { .. } => true,
            End::Reader { reader } => {
                reader.role() == RingRole::Relay && class == SideClass::Datagram
            }
        }
    }

    /// The end of the forwarder's pass over a writer's sinks: announce what was published without
    /// announcing ([`forward_side_deferred`](Self::forward_side_deferred)), one `write(2)` at most
    /// ([`flush`](Self::flush)). A reader has no pass to end.
    fn forward_side_flush(&self) {
        self.flush();
    }

    /// What the forwarder tells the **relay slot's reader** as the source of the ring's route: the
    /// datagram hold (set and refreshed while no sink has room, cleared with one write to the room
    /// eventfd when room returns) and the sink limit (kept when 0: not told). Written as words in the
    /// reader's own page for the author. An audience reader and a writer ignore it.
    fn side_feedback(&self, feedback: SideFeedback) {
        let Some(reader) = self.relay_reader() else {
            return;
        };
        if feedback.sink_limit != 0 {
            reader.set_sink_limit(u32::try_from(feedback.sink_limit).unwrap_or(u32::MAX));
        }
        reader.set_datagram_hold(feedback.hold);
        // The forwarder's stream lane waits for room at a sink: the declared hold of §3.5. The note
        // is repeated at least once a second while the wait lasts, and the writer reads a
        // declaration older than 2 s as stale.
        if feedback.stream_wait {
            reader.declare_hold();
        } else {
            reader.clear_hold();
        }
    }

    /// Whether the stream lane has room for a frame now (the datagram lane always has).
    fn side_room(&self, class: SideClass) -> bool {
        match (&self.end, class) {
            (End::Writer { ring, .. }, SideClass::Stream) => ring.stream_room(),
            _ => true,
        }
    }

    /// Publish one frame into the ring: a datagram-class frame into the lossy lane without waiting;
    /// a stream-class frame into the reliable lane, **waiting** for room while a reader that is not
    /// demoted has the oldest 32 frames unread (at most the hold bound, 2 s, per reader: then that
    /// reader is demoted and the lane flows). See [`forward_side`](Self::forward_side) for the
    /// refusals.
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        if let End::Reader { .. } = &self.end {
            return self.take_up(&frame, class);
        }
        match class {
            SideClass::Datagram => self.publish(&frame, class),
            SideClass::Stream => {
                let ring = self.check(&frame, class)?;
                ring.send_stream(&frame).await.map_err(|e| match e {
                    StreamRefusal::TooLarge { size, max } => SideRefused::TooLarge { size, max },
                    StreamRefusal::Full => SideRefused::Full,
                    StreamRefusal::NoRuntime(why) => SideRefused::Io(why),
                })
            }
        }
    }

    /// Publish one frame into the ring without waiting. A datagram-class frame is never refused
    /// for room (the lane is lossy: a reader that does not keep up is lapped and counts it); a
    /// stream-class frame is [`Full`](SideRefused::Full) when the lane has no room (a reader has the
    /// oldest 32 frames unread). A frame that is not a channel frame, or whose class bit is not the
    /// class it is sent as, is [`Malformed`](SideRefused::Malformed), one over the lane's frame limit
    /// [`TooLarge`](SideRefused::TooLarge), and a reader's end refuses every frame
    /// [`NotCarried`](SideRefused::NotCarried).
    fn forward_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        if let End::Reader { .. } = &self.end {
            return self.take_up(&frame, class);
        }
        match class {
            SideClass::Datagram => self.publish(&frame, class),
            SideClass::Stream => self
                .check(&frame, class)?
                .try_send_stream(&frame)
                .map_err(|e| match e {
                    StreamRefusal::TooLarge { size, max } => SideRefused::TooLarge { size, max },
                    StreamRefusal::Full => SideRefused::Full,
                    StreamRefusal::NoRuntime(why) => SideRefused::Io(why),
                }),
        }
    }

    /// A reader takes the ring's stream lane's frames through
    /// [`recv_side_stream`](Transport::recv_side_stream) and not through `recv_bytes`, which is the
    /// datagram lane's.
    fn side_stream_lane(&self) -> bool {
        matches!(self.end, End::Reader { .. })
    }

    /// The next frame of the stream lane, in order, on a reader; the gaps a demotion makes are
    /// counted ([`RingStats::stream_missed`]) and skipped (a receiver learns of what it lost from the
    /// sequences; [`recv_stream`](Self::recv_stream) tells a gap in place). `Err(Closed)` once the lane
    /// has ended.
    async fn recv_side_stream(&self) -> Result<Bytes, FaceError> {
        let mut skipped = 0u32;
        loop {
            match self.recv_stream().await? {
                StreamItem::Frame(frame) => return Ok(Bytes::from(frame)),
                StreamItem::Gap(_) => {
                    skipped += 1;
                    if skipped >= SKIPS_PER_TURN {
                        skipped = 0;
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }

    /// The next channel frame of the ring, on a reader; never on a writer. The writer's
    /// end-of-stream frame ends the face ([`FaceError::Closed`]), and a frame that is not a channel
    /// frame is dropped and counted, never returned: nothing a ring carries reaches the forwarder as
    /// an NDN packet.
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        let End::Reader { reader } = &self.end else {
            return std::future::pending().await;
        };
        let mut skipped = 0u32;
        loop {
            if self.ended.load(Ordering::Acquire) {
                return Err(FaceError::Closed);
            }
            if self.lane_over.load(Ordering::Acquire) {
                return self.closed_after_stream().await;
            }
            let Some(frame) = reader.recv().await else {
                // The wake pipe closed with no end-of-stream frame: the writer died.
                self.lane_over.store(true, Ordering::Release);
                continue;
            };
            match classify(&frame) {
                Read::Channel => {
                    self.counted.fetch_add(1, Ordering::Relaxed);
                    return Ok(Bytes::from(frame));
                }
                Read::Eos => {
                    self.clean.store(true, Ordering::Relaxed);
                    self.lane_over.store(true, Ordering::Release);
                }
                Read::Malformed => {
                    self.malformed.fetch_add(1, Ordering::Relaxed);
                    skipped += 1;
                    if skipped >= SKIPS_PER_TURN {
                        skipped = 0;
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }

    /// NDN packets never travel on a ring.
    async fn send_bytes(&self, _wire: Bytes) -> Result<(), FaceError> {
        Err(FaceError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "a channel ring carries channel frames only: send an NDN packet on a link or the local face",
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn ring_name(tag: &str) -> Name {
        format!(
            "/ring-test/{}/{tag}/32=chan/32=ring/00ff",
            std::process::id()
        )
        .parse()
        .unwrap()
    }

    /// A channel frame of `len` octets whose second octet and tail say which frame it is.
    fn frame(len: usize, n: u8) -> Bytes {
        let mut v = vec![n; len];
        v[0] = SIDE_MARKER;
        Bytes::from(v)
    }

    const SECRET: RingSecret = [0x5a; 32];

    async fn recv(face: &RingFace) -> Result<Bytes, FaceError> {
        tokio::time::timeout(Duration::from_secs(3), face.recv_bytes())
            .await
            .expect("a frame within 3 s")
    }

    /// Whether the face has a frame waiting now (it does not wait for one).
    async fn nothing_waiting(face: &RingFace) -> bool {
        tokio::time::timeout(Duration::from_millis(150), face.recv_bytes())
            .await
            .is_err()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_reader_receives_what_the_writer_publishes_byte_identical_and_in_order() {
        let name = ring_name("every");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 1400)
            .await
            .unwrap();
        assert!(writer.is_writer());
        assert_eq!(writer.side_frame_max(), 1400);
        let a = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        let b = RingFace::attach(FaceId(3), &name, &SECRET).await.unwrap();
        assert_eq!(writer.readers(), 2);

        // Exact sizes: the shortest channel frame, a middling one, the longest the ring takes.
        let sent = [frame(CHANNEL_FRAME_MIN, 1), frame(777, 2), frame(1400, 3)];
        for f in &sent {
            writer
                .send_side(f.clone(), SideClass::Datagram)
                .await
                .unwrap();
        }
        for reader in [&a, &b] {
            for f in &sent {
                assert_eq!(&recv(reader).await.unwrap(), f);
            }
            assert_eq!(reader.stats().received, 3);
            assert_eq!(reader.stats().lapped, 0);
        }
        assert_eq!(writer.stats().published, 3);
        // `forward_side`, the forwarder's call, publishes the same.
        writer
            .forward_side(frame(100, 9), SideClass::Datagram)
            .unwrap();
        assert_eq!(recv(&a).await.unwrap(), frame(100, 9));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reader_cannot_write_the_ring_by_face_or_by_mapping() {
        let name = ring_name("ro");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 200)
            .await
            .unwrap();
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();

        // By face: a reader carries nothing out, in either class or by either call.
        assert_eq!(reader.side_frame_max(), 0);
        for class in [SideClass::Datagram, SideClass::Stream] {
            assert_eq!(
                reader.send_side(frame(100, 1), class).await,
                Err(SideRefused::NotCarried)
            );
            assert_eq!(
                reader.forward_side(frame(100, 1), class),
                Err(SideRefused::NotCarried)
            );
        }
        assert!(reader.send_bytes(frame(100, 1)).await.is_err());
        assert_eq!(
            writer.stats().published,
            0,
            "nothing the reader tried reached the ring"
        );

        // By mapping: the fd the ring hands a reader cannot be mapped writable, so a process
        // that holds the secret and the fd still cannot forge a frame another reader sees.
        let path = control_path(&name).unwrap();
        let cap = capability_token(&name, &SECRET);
        let data =
            tokio::task::spawn_blocking(move || connect_broadcast_handoff(&path, &cap, None))
                .await
                .unwrap()
                .unwrap()
                .data;
        let rw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                data.as_raw_fd(),
                0,
            )
        };
        assert_eq!(
            rw,
            libc::MAP_FAILED,
            "a writable mapping of the data region is refused"
        );
        // A sealed memfd refuses with EPERM (Linux); an O_RDONLY fd of a shm object with EACCES.
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(if cfg!(target_os = "linux") {
                libc::EPERM
            } else {
                libc::EACCES
            })
        );
        let ro = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_SHARED,
                data.as_raw_fd(),
                0,
            )
        };
        assert_ne!(
            ro,
            libc::MAP_FAILED,
            "a read-only mapping is what a reader gets"
        );
        unsafe { libc::munmap(ro, 4096) };
        // And the writer's frames are still what the reader reads.
        writer
            .send_side(frame(60, 4), SideClass::Datagram)
            .await
            .unwrap();
        assert_eq!(recv(&reader).await.unwrap(), frame(60, 4));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_attach_refuses_a_wrong_secret_at_once_and_the_ring_still_serves_the_right_one() {
        let name = ring_name("cap");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 200)
            .await
            .unwrap();
        let started = std::time::Instant::now();
        // A wrong secret, then the secret of another ring of the same name's digest, then none.
        for wrong in [&[0x11u8; 32][..], &SECRET[..31], &[]] {
            match RingFace::attach(FaceId(9), &name, wrong).await {
                Err(RingError::Refused) => {}
                Err(e) => panic!("a wrong capability must be Refused, got: {e}"),
                Ok(_) => panic!("a wrong capability was handed the ring"),
            }
        }
        assert!(
            started.elapsed() < ATTACH_PAUSE * 20,
            "a refusal is final, not retried for {ATTACH_TRIES} tries: {:?}",
            started.elapsed()
        );
        assert_eq!(
            writer.readers(),
            0,
            "no reader was registered for a refused attach"
        );
        // The ring still serves the holder of the secret (three refusals did not end it).
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        writer
            .send_side(frame(50, 7), SideClass::Datagram)
            .await
            .unwrap();
        assert_eq!(recv(&reader).await.unwrap(), frame(50, 7));
        // The secret is bound to the name: it opens no other ring.
        let other = ring_name("cap-other");
        let _other_writer = RingFace::offer(FaceId(3), &other, &[0x99; 32], 200)
            .await
            .unwrap();
        assert!(matches!(
            RingFace::attach(FaceId(4), &other, &SECRET).await,
            Err(RingError::Refused)
        ));
    }

    #[test]
    fn the_two_tokens_of_a_ring_are_distinct_and_labelled_for_the_channel() {
        let n = ring_name("tokens");
        assert_ne!(rendezvous_token(&n), capability_token(&n, &[]));
        assert_ne!(capability_token(&n, b"a"), capability_token(&n, b"b"));
        assert_ne!(
            capability_token(&n, b"a"),
            capability_token(&ring_name("tokens2"), b"a"),
            "a secret cannot be lifted to another ring"
        );
        // The labels are the channel's: a rendezvous and a capability of one name never collide.
        assert_eq!(
            rendezvous_token(&n),
            sha256_parts(&[b"ndn-channel\x00rendezvous\x00", &n.encode_to_tlv()])
        );
        assert_ne!(
            rendezvous_token(&n),
            sha256_parts(&[b"ndn-channel\x00capability\x00", &n.encode_to_tlv()])
        );
        assert_eq!(
            capability_token(&n, b"s"),
            sha256_parts(&[b"ndn-channel\x00capability\x00", &n.encode_to_tlv(), b"s"])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_name_no_one_serves_is_not_here_at_once() {
        let name = ring_name("nobody");
        assert!(!served_here(&name).unwrap());
        let started = std::time::Instant::now();
        assert!(matches!(
            RingFace::attach(FaceId(1), &name, &SECRET).await,
            Err(RingError::NotHere(_))
        ));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "no retries for an absent socket"
        );
        // A crashed writer's stale socket is no ring either: the attach says so after its
        // tries, and an offer of the name reclaims the path.
        let path = control_path(&name).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        assert!(matches!(
            RingFace::attach(FaceId(1), &name, &SECRET).await,
            Err(RingError::NotHere(_))
        ));
        let writer = RingFace::offer(FaceId(2), &name, &SECRET, 100)
            .await
            .unwrap();
        assert!(served_here(&name).unwrap());
        drop(writer);
        assert!(
            !served_here(&name).unwrap(),
            "a writer that ends takes its socket with it"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_name_is_offered_once_and_a_live_ring_is_not_hijacked() {
        let name = ring_name("twice");
        let first = RingFace::offer(FaceId(1), &name, &SECRET, 100)
            .await
            .unwrap();
        match RingFace::offer(FaceId(2), &name, &SECRET, 100).await {
            Err(RingError::AlreadyServed(_)) => {}
            Err(e) => panic!("a second offer of a live name must be AlreadyServed, got: {e}"),
            Ok(_) => panic!("a live ring's name was taken over"),
        }
        // The first is untouched.
        let reader = RingFace::attach(FaceId(3), &name, &SECRET).await.unwrap();
        first
            .send_side(frame(40, 1), SideClass::Datagram)
            .await
            .unwrap();
        assert_eq!(recv(&reader).await.unwrap(), frame(40, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reader_that_attaches_late_misses_the_earlier_frames_and_the_ring_says_so() {
        let name = ring_name("late");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 100)
            .await
            .unwrap();
        for n in 1..=5u8 {
            writer
                .send_side(frame(50, n), SideClass::Datagram)
                .await
                .unwrap();
        }
        let late = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        assert!(
            nothing_waiting(&late).await,
            "the frames before the attach are gone for it"
        );
        writer
            .send_side(frame(50, 6), SideClass::Datagram)
            .await
            .unwrap();
        assert_eq!(recv(&late).await.unwrap(), frame(50, 6));
        let stats = late.stats();
        assert_eq!(stats.received, 1);
        assert_eq!(
            stats.published, 6,
            "the ring's count says six were published: a reader that has one knows it missed five"
        );
        assert_eq!(stats.lapped, 0, "they were never its to lose: not lapping");

        // A reader that attached in time but does not keep up is lapped, and counts what it lost.
        let slow = RingFace::attach(FaceId(3), &name, &SECRET).await.unwrap();
        let extra = RING_SLOTS as u64 + 44;
        for i in 0..extra {
            let mut f = frame(50, 0).to_vec();
            f[1..9].copy_from_slice(&i.to_be_bytes());
            writer
                .send_side(Bytes::from(f), SideClass::Datagram)
                .await
                .unwrap();
        }
        let first = recv(&slow).await.unwrap();
        assert_eq!(
            u64::from_be_bytes(first[1..9].try_into().unwrap()),
            44,
            "the oldest frames went first"
        );
        assert_eq!(slow.stats().lapped, 44, "the loss is counted, not silent");
        // The writer was never paced: it published all of them with a reader that read none.
        assert_eq!(writer.stats().published, 6 + extra);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_end_of_stream_frame_is_told_from_a_channel_frame_by_length() {
        let name = ring_name("eos");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 100)
            .await
            .unwrap();
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();

        // The writer cannot publish an end-of-stream frame, or one too short to be a channel
        // frame, by the side path.
        for short in [1, 2, CHANNEL_FRAME_MIN - 1] {
            assert_eq!(
                writer.send_side(frame(short, 3), SideClass::Datagram).await,
                Err(SideRefused::Malformed),
                "{short} octets"
            );
        }
        assert_eq!(
            writer
                .send_side(Bytes::from_static(&[EOS]), SideClass::Datagram)
                .await,
            Err(SideRefused::Malformed)
        );
        assert_eq!(writer.stats().published, 0);

        // What is on the ring raw: a 35-octet marked frame, an unmarked frame of channel length
        // (an NDN Data's first octet), then the shortest channel frame, then a longest one.
        // Only the last two are channel frames; the first two are dropped and counted.
        let End::Writer { ring, .. } = &writer.end else {
            unreachable!()
        };
        ring.publish(&frame(CHANNEL_FRAME_MIN - 1, 1));
        let mut ndn = vec![0x06; 80];
        ndn[1] = 0x4e;
        ring.publish(&ndn);
        ring.publish(&frame(CHANNEL_FRAME_MIN, 2));
        ring.publish(&frame(100, 3));
        assert_eq!(recv(&reader).await.unwrap(), frame(CHANNEL_FRAME_MIN, 2));
        assert_eq!(recv(&reader).await.unwrap(), frame(100, 3));
        assert_eq!(reader.stats().malformed, 2);
        assert_eq!(reader.stats().received, 2);
        assert_eq!(reader.ended_cleanly(), None);

        // The writer ends: the reader sees the end-of-stream frame and says it was clean.
        drop(writer);
        assert!(matches!(recv(&reader).await, Err(FaceError::Closed)));
        assert_eq!(reader.ended_cleanly(), Some(true));
        assert!(
            matches!(recv(&reader).await, Err(FaceError::Closed)),
            "and stays ended"
        );
    }

    /// A stream-class channel frame of `len` octets tagged `n` (octet 1: `ver 1 | class 1 | kind 0`).
    fn stream_frame(len: usize, n: u8) -> Bytes {
        let mut v = vec![n; len];
        v[0] = SIDE_MARKER;
        v[1] = 0x30;
        Bytes::from(v)
    }

    /// What each shared-memory face carries, as the forwarder and a sender that asks see it: the
    /// ordered, reliable ring pair of two processes (`SpscFace`) carries both classes once its
    /// app opened the channel lanes, the broadcast ring's writer both classes (a lossy datagram lane
    /// and a reliable stream lane), and its reader nothing out, and the stream lane in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_shared_memory_faces_report_which_side_classes_they_carry() {
        let (spsc, fds) =
            crate::spsc::SpscFace::create_anon_channel_with(FaceId(90), 16, 256).unwrap();
        assert!(
            !spsc.side_carries(SideClass::Datagram) && !spsc.side_carries(SideClass::Stream),
            "nothing until the app opens the lanes"
        );
        let app = crate::spsc::SpscHandle::from_channel_fds(fds).unwrap();
        assert!(app.open_channel());
        assert!(spsc.side_carries(SideClass::Datagram) && spsc.side_carries(SideClass::Stream));
        let name = ring_name("carries");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 300)
            .await
            .unwrap();
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        assert!(writer.side_carries(SideClass::Datagram));
        assert!(
            writer.side_carries(SideClass::Stream),
            "the ring has a reliable stream lane"
        );
        assert!(!writer.side_stream_lane(), "a writer reads nothing");
        assert!(
            !reader.side_carries(SideClass::Datagram) && !reader.side_carries(SideClass::Stream)
        );
        assert!(
            reader.side_stream_lane(),
            "a reader takes the stream class through recv_side_stream"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_writer_refuses_what_the_side_path_refuses_and_is_never_full() {
        let name = ring_name("writer");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 300)
            .await
            .unwrap();
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();

        // An NDN packet is not a side frame; one over the ring's frame limit is `TooLarge`.
        let ndn = Bytes::from(vec![0x06; 100]);
        assert_eq!(
            writer.send_side(ndn.clone(), SideClass::Datagram).await,
            Err(SideRefused::Malformed)
        );
        assert_eq!(
            writer.forward_side(ndn, SideClass::Datagram),
            Err(SideRefused::Malformed)
        );
        let too_large = SideRefused::TooLarge {
            size: 301,
            max: 300,
        };
        assert_eq!(
            writer.send_side(frame(301, 1), SideClass::Datagram).await,
            Err(too_large.clone())
        );
        assert_eq!(
            writer.forward_side(frame(301, 1), SideClass::Datagram),
            Err(too_large)
        );
        assert_eq!(
            writer.forward_side(frame(300, 1), SideClass::Datagram),
            Ok(())
        );
        assert_eq!(recv(&reader).await.unwrap(), frame(300, 1));

        // The face says so as a fact of its medium: a writer carries both classes, a reader (which
        // carries nothing out) none.
        assert!(writer.side_carries(SideClass::Datagram));
        assert!(writer.side_carries(SideClass::Stream));
        assert!(!reader.side_carries(SideClass::Datagram));

        // The class bit of a frame is its lane's. A frame sent as the other class than its own bit
        // says is refused at the writer, and counted: a reader would drop it.
        assert_eq!(
            writer.forward_side(frame(100, 1), SideClass::Stream),
            Err(SideRefused::Malformed)
        );
        assert_eq!(
            writer
                .send_side(stream_frame(100, 1), SideClass::Datagram)
                .await,
            Err(SideRefused::Malformed)
        );
        assert_eq!(writer.stats().class_refused, 2);
        // One over the stream lane's frame limit is `TooLarge`.
        assert_eq!(
            writer.forward_side(stream_frame(STREAM_FRAME_MAX + 1, 1), SideClass::Stream),
            Err(SideRefused::TooLarge {
                size: STREAM_FRAME_MAX + 1,
                max: STREAM_FRAME_MAX
            })
        );

        // NDN packets do not travel on a ring, and a writer receives nothing.
        assert!(writer.send_bytes(frame(100, 1)).await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), writer.recv_bytes())
                .await
                .is_err()
        );

        // A reader that reads nothing never fills it: the writer takes 10 rings' worth.
        for i in 0..(RING_SLOTS as usize * 10) {
            assert_eq!(
                writer.forward_side(frame(50, (i % 15) as u8), SideClass::Datagram),
                Ok(()),
                "frame {i}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ring_for_an_unusable_frame_limit_is_refused_with_the_range() {
        for asked in [0, CHANNEL_FRAME_MIN - 1, RING_FRAME_MAX + 1] {
            match RingFace::offer(FaceId(1), &ring_name("limit"), &SECRET, asked).await {
                Err(RingError::FrameMax { asked: a, min, max }) => {
                    assert_eq!((a, min, max), (asked, CHANNEL_FRAME_MIN, RING_FRAME_MAX));
                }
                Err(e) => panic!("expected FrameMax for {asked}, got: {e}"),
                Ok(_) => panic!("a ring for {asked} octets was offered"),
            }
        }
        assert_eq!(
            sealed_geometry(1400),
            (RING_SLOTS, (1400 + RING_SLOT_HEADROOM) as u32)
        );
        assert!(
            !served_here(&ring_name("limit")).unwrap(),
            "a refused offer leaves no socket"
        );
    }

    /// The class bit of a frame must be its lane's, at the writer (the sender is told) and at a
    /// reader (a hostile writer cannot make a stream frame ride the datagram lane, or the other way:
    /// it is dropped and counted and the frames behind it are read).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_frame_of_the_wrong_class_for_its_lane_is_malformed() {
        let name = ring_name("class");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 300)
            .await
            .unwrap();
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        // A datagram-class frame sent as a stream frame, and a stream-class frame as a datagram.
        assert_eq!(
            writer.forward_side(frame(60, 1), SideClass::Stream),
            Err(SideRefused::Malformed)
        );
        assert_eq!(
            writer.forward_side(stream_frame(60, 1), SideClass::Datagram),
            Err(SideRefused::Malformed)
        );
        // A hostile writer's process publishes what the face would refuse, straight into the lanes.
        let End::Writer { ring, .. } = &writer.end else {
            unreachable!()
        };
        assert!(ring.publish(&stream_frame(60, 2))); // a stream frame on the datagram lane
        assert!(ring.publish(&frame(60, 3)));
        ring.try_send_stream(&frame(60, 4)).unwrap(); // a datagram frame on the stream lane
        ring.try_send_stream(&stream_frame(60, 5)).unwrap();
        assert_eq!(recv(&reader).await.unwrap(), frame(60, 3));
        match tokio::time::timeout(Duration::from_secs(3), reader.recv_stream())
            .await
            .expect("a stream frame within 3 s")
            .unwrap()
        {
            StreamItem::Frame(f) => assert_eq!(f, stream_frame(60, 5).to_vec()),
            other => panic!("expected the stream frame, got {other:?}"),
        }
        assert_eq!(
            reader.stats().malformed,
            2,
            "one frame of the wrong class on each lane is dropped and counted"
        );
    }

    /// The stream lane through the face: both classes ride one ring, a stream frame is held for a
    /// reader that has not read, and a datagram is never held for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stream_class_is_reliable_through_the_face_and_the_datagram_class_is_not_held() {
        let name = ring_name("stream");
        let writer = Arc::new(
            RingFace::offer(FaceId(1), &name, &SECRET, 300)
                .await
                .unwrap(),
        );
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        for i in 0..32u8 {
            writer
                .forward_side(stream_frame(100, i), SideClass::Stream)
                .unwrap();
        }
        assert!(!writer.side_room(SideClass::Stream));
        assert!(writer.side_room(SideClass::Datagram));
        assert_eq!(
            writer.forward_side(stream_frame(100, 32), SideClass::Stream),
            Err(SideRefused::Full),
            "the stream lane is held for a reader that has 32 frames unread"
        );
        // The datagram lane is never held for it.
        for i in 0..(RING_SLOTS as usize * 2) {
            writer
                .forward_side(frame(50, (i % 15) as u8), SideClass::Datagram)
                .unwrap();
        }
        // A sender that waits is released by the reader's next frame, in order.
        let sender = {
            let writer = Arc::clone(&writer);
            tokio::spawn(async move {
                writer
                    .send_side(stream_frame(100, 33), SideClass::Stream)
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!sender.is_finished());
        let first = tokio::time::timeout(Duration::from_secs(2), reader.recv_side_stream())
            .await
            .expect("the first stream frame")
            .unwrap();
        assert_eq!(first, stream_frame(100, 0));
        tokio::time::timeout(Duration::from_secs(2), sender)
            .await
            .expect("released by the reader's read")
            .unwrap()
            .unwrap();
        for i in 1..32u8 {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), reader.recv_side_stream())
                    .await
                    .unwrap()
                    .unwrap(),
                stream_frame(100, i)
            );
        }
        assert_eq!(
            reader.recv_side_stream().await.unwrap(),
            stream_frame(100, 33)
        );
        assert_eq!(writer.stats().stream_published, 33);
        assert_eq!(reader.stats().stream_received, 33);
    }

    /// The watchdog demotes a reader that holds the writer even when no sender is waiting, and the
    /// face counts it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_watchdog_demotes_a_reader_that_holds_the_lane_though_no_sender_waits() {
        let name = ring_name("watchdog");
        let config = RingConfig {
            timing: RingTiming {
                hold_max: Duration::from_millis(300),
                ..RingTiming::default()
            },
            ..RingConfig::default()
        };
        let writer = RingFace::offer_with(FaceId(1), &name, &SECRET, 300, &config)
            .await
            .unwrap();
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        for i in 0..32u8 {
            writer
                .forward_side(stream_frame(100, i), SideClass::Stream)
                .unwrap();
        }
        assert_eq!(writer.stats().readers_demoted, 0);
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(
            writer.stats().readers_demoted,
            1,
            "a reader that read none of 32 frames for the bound is demoted by the watchdog"
        );
        assert!(
            writer.side_room(SideClass::Stream),
            "a demoted reader holds nobody"
        );
        // It is told what it lost, when it reads.
        writer
            .forward_side(stream_frame(100, 40), SideClass::Stream)
            .unwrap();
        assert!(matches!(
            reader.recv_stream().await.unwrap(),
            StreamItem::Frame(_) | StreamItem::Gap(_)
        ));
    }

    /// A host's budget of ring capacity: a ring past it is refused with the budget and what to do, and
    /// the capacity of a ring that ends is given back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ring_past_the_hosts_budget_is_refused_saying_why_and_a_closed_ring_gives_it_back() {
        let (capacity, slot_size) = sealed_geometry(300);
        let one = BroadcastWriter::capacity_bytes(capacity, slot_size) as u64;
        assert!(
            one > 4 << 20 && one < 8 << 20,
            "a ring maps the datagram lane and 4 MiB of stream lane: {one}"
        );
        let config = RingConfig {
            budget: RingBudget::new(one * 2 + one / 2),
            ..RingConfig::default()
        };
        let budget = &config.budget;
        let a = RingFace::offer_with(FaceId(1), &ring_name("budget-a"), &SECRET, 300, &config)
            .await
            .unwrap();
        let b = RingFace::offer_with(FaceId(2), &ring_name("budget-b"), &SECRET, 300, &config)
            .await
            .unwrap();
        assert_eq!(budget.used(), 2 * one);
        let refused =
            RingFace::offer_with(FaceId(3), &ring_name("budget-c"), &SECRET, 300, &config).await;
        match refused {
            Err(e @ RingError::BudgetSpent { .. }) => {
                let text = e.to_string();
                assert!(
                    text.contains("ring budget is spent") && text.contains("close channels"),
                    "the refusal says why and what to do: {text}"
                );
            }
            Err(e) => panic!("expected BudgetSpent, got: {e}"),
            Ok(_) => panic!("a third ring was offered past the budget"),
        }
        assert!(
            !served_here(&ring_name("budget-c")).unwrap(),
            "a refused offer leaves no socket"
        );
        drop(a);
        let c = RingFace::offer_with(FaceId(3), &ring_name("budget-c"), &SECRET, 300, &config)
            .await
            .expect("the capacity of the ring that ended is free again");
        assert_eq!(budget.used(), 2 * one);
        drop((b, c));
        assert_eq!(budget.used(), 0);
        assert_eq!(RingBudget::host().limit(), 1 << 30);
    }

    /// The relay slot over the real control socket: a forwarder that proves the relay secret holds
    /// it, a process with the audience secret only does not, a second forwarder is told it is taken
    /// and the slot frees when its holder leaves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_relay_slot_is_the_forwarders_who_proves_the_relay_secret_and_there_is_one() {
        let name = ring_name("relay");
        let config = RingConfig {
            relay_secret: Some([0x33; 32]),
            ..RingConfig::default()
        };
        let writer = RingFace::offer_with(FaceId(1), &name, &SECRET, 300, &config)
            .await
            .unwrap();

        // The audience secret and a wrong relay secret: declined, saying what it lacks, no place made.
        match RingFace::attach_relay(FaceId(2), &name, &SECRET, &[0x44; 32]).await {
            Err(RingError::Declined(why)) => assert!(
                why.contains("relay secret"),
                "the refusal names the relay secret: {why}"
            ),
            other => panic!("a wrong relay secret got: {:?}", other.map(|f| f.role())),
        }
        assert_eq!(writer.readers(), 0, "a refused relay holds no place");
        // A wrong audience secret fails as it always did, relay secret or not.
        assert!(matches!(
            RingFace::attach_relay(FaceId(2), &name, &[0x01; 32], &[0x33; 32]).await,
            Err(RingError::Refused)
        ));

        // The right pair holds the slot, and an audience reader beside it.
        let relay = RingFace::attach_relay(FaceId(3), &name, &SECRET, &[0x33; 32])
            .await
            .unwrap();
        assert_eq!(relay.role(), Some(RingRole::Relay));
        let audience = RingFace::attach(FaceId(4), &name, &SECRET).await.unwrap();
        assert_eq!(audience.role(), Some(RingRole::Audience));
        assert_eq!(writer.role(), None);

        // One forwarder per ring.
        match RingFace::attach_relay(FaceId(5), &name, &SECRET, &[0x33; 32]).await {
            Err(e @ RingError::RelaySlotTaken) => assert!(
                e.to_string()
                    .contains("relay slot is taken by another forwarder")
                    && e.to_string().contains("one forwarder per ring"),
                "{e}"
            ),
            other => panic!("a second relay got: {:?}", other.map(|f| f.role())),
        }
        writer
            .send_side(frame(80, 1), SideClass::Datagram)
            .await
            .unwrap();
        assert_eq!(recv(&relay).await.unwrap(), frame(80, 1));
        assert_eq!(recv(&audience).await.unwrap(), frame(80, 1));

        // The slot frees when its holder leaves.
        drop(relay);
        let mut again = None;
        for _ in 0..100 {
            match RingFace::attach_relay(FaceId(6), &name, &SECRET, &[0x33; 32]).await {
                Ok(r) => {
                    again = Some(r);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        assert!(
            again.is_some(),
            "the relay slot frees when its holder leaves"
        );
    }

    /// A writer that ends removes the socket it bound and no other: a ring offered again at the name
    /// after the first one's socket was lost (a crash, a clean-up) owns its own socket, which the
    /// first one's drop must not unlink.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_writer_that_ends_does_not_remove_the_socket_a_successor_bound_at_its_name() {
        let name = ring_name("successor");
        let first = RingFace::offer(FaceId(1), &name, &SECRET, 100)
            .await
            .unwrap();
        let path = control_path(&name).unwrap();
        // The first one's socket is gone and another process's is at the name.
        std::fs::remove_file(&path).unwrap();
        let _successor = std::os::unix::net::UnixListener::bind(&path).unwrap();
        drop(first);
        assert!(
            path.exists(),
            "the first ring's drop removed the socket a successor bound at the same name"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ring_offered_without_a_relay_secret_has_no_relay_slot() {
        let name = ring_name("norelay");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 300)
            .await
            .unwrap();
        match RingFace::attach_relay(FaceId(2), &name, &SECRET, &[0x33; 32]).await {
            Err(RingError::Declined(why)) => assert!(
                why.contains("no relay slot") && why.contains("audience reader"),
                "{why}"
            ),
            other => panic!(
                "a ring with no relay secret gave: {:?}",
                other.map(|f| f.role())
            ),
        }
        assert_eq!(writer.readers(), 0);
    }

    /// A writer that ends cleanly closes the stream lane as well as the datagram lane: the reader
    /// reads what was left, then both end, and it says the end was clean.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_writer_that_ends_cleanly_closes_both_lanes() {
        let name = ring_name("close");
        let writer = RingFace::offer(FaceId(1), &name, &SECRET, 300)
            .await
            .unwrap();
        let reader = RingFace::attach(FaceId(2), &name, &SECRET).await.unwrap();
        writer
            .forward_side(stream_frame(80, 1), SideClass::Stream)
            .unwrap();
        writer
            .forward_side(frame(80, 2), SideClass::Datagram)
            .unwrap();
        drop(writer);
        assert_eq!(recv(&reader).await.unwrap(), frame(80, 2));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), reader.recv_stream())
                .await
                .unwrap(),
            Ok(StreamItem::Frame(f)) if f == stream_frame(80, 1).to_vec()
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), reader.recv_stream())
                .await
                .unwrap(),
            Err(FaceError::Closed)
        ));
        assert!(matches!(recv(&reader).await, Err(FaceError::Closed)));
        assert_eq!(reader.ended_cleanly(), Some(true));
    }
}

/// The relay reader as a face and the writer's view of the relay slot: a child module of this one.
#[cfg(test)]
#[path = "ring_relay_tests.rs"]
mod relay_tests;
