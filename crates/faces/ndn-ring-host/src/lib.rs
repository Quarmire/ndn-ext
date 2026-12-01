//! `ndn-ring-host`: the host of same-host channel rings for `ndn-heap` nodes (SHAPES-RING stage 4;
//! docs/specs/channel.md §14.9, heap.md §10.9).
//!
//! A [`RingHost`] implements `ndn_heap::CarrierHost` over `ndn-face-shm`'s broadcast **ring pair**:
//! two lanes of shared memory under one name, one secret and one control socket, a lossy datagram
//! lane and a reliable stream lane. A node that has a host lists the ring carrier (kind 5) in its
//! asks and offers a ring for every channel it sends (but `Ask`): the ring's [`RingCarrier`]
//! carries **every** frame of the channel, to the receivers on this host (they attach the ring with
//! the secret from the sealed session and read both lanes themselves, with no face added to any
//! forwarder) and, through the host's forwarder reading the ring, to the rest. A receiver on the
//! ring sends its route one `Unsub` and no `Keep`s: the ring carries what the route would.
//!
//! ```text
//!  sender node ── RingCarrier ══ ring pair ══╦══ receiver node (RingHost::attach_ring)
//!                                            ║
//!                          relay reader ═════╝  (the host's own forwarder, bound by
//!                          `SideTable::bind_ring`, carries the frames to links)
//! ```
//!
//! # What is where
//!
//! * [`RingHost`], [`RingHostConfig`], [`EngineBinding`]: the host, its budget (1 GiB of ring
//!   capacity by default) and the optional in-process forwarder that reads its rings.
//! * [`RingCarrier`]: the complete carrier of one ring (datagram size that follows the forwarder's
//!   `sink_limit`, `Full` while the relay slot holds, passes announced once, the welcome gate).
//! * `attach_ring` returns the heap's `RingReader` with an **ingress** of [`INGRESS_BASE`] and up:
//!   numbers the host's forwarder never gives a face, one for each attach.
//!
//! # Linux only
//!
//! The ring needs an eventfd no reader reads and `memfd` seals. On any other target the crate
//! compiles and [`RingHost`] makes no ring: `offer_ring` is refused
//! [`Unavailable`](ndn_heap::RingRefused::Unavailable) ("use the shared-memory plane through the
//! forwarder, channel.md §14.14"), and `attach_ring` answers
//! [`NotHere`](ndn_heap::RingRefused::NotHere), so a node on such a host that a Linux sender
//! offers a ring to falls back to the route and becomes an ordinary route receiver.
//!
//! # Who carries a ring onward
//!
//! * **(a) An [`EngineBinding`]** (the engine that carries your links is in this process): built.
//! * **(c) [`RingHostConfig::local_only`]**: the rings serve readers on this host and nothing else;
//!   a host with neither refuses `offer_ring` (`Unavailable`, saying what to do), so the channel
//!   stays on the node's fixed carrier instead of being stranded on a ring nobody reads.
//! * **(b) A forwarder in another process** (`ndn-fwd`, told of each ring by the signed
//!   `side/ring-attach` command from the holder): **not built**. The client side (a holder that
//!   sends the command with the ring's relay secret) does not exist, and the heap never gives the
//!   relay secret out; such a node is refused as above until it does.
//!
//! Also fail-closed: an offer near the process's `RLIMIT_NOFILE` is refused
//! (`RingHostConfig::fd_limit` overrides the limit read from `/proc/self/limits`).
//!
//! # Sockets
//!
//! A ring's control socket lives in `$XDG_RUNTIME_DIR/ndn/ring/`, the directory `ndn-face-shm`
//! checks (owned by the user, mode 0700, no symlink) and opens; this crate makes and connects no
//! socket anywhere else and has no fallback to `/tmp`. Only the owner's own user attaches.

mod config;
#[cfg(target_os = "linux")]
mod delegated;
#[cfg(target_os = "linux")]
mod gate;
mod host;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod reader;

#[cfg(target_os = "linux")]
mod carrier;

pub use config::{DEFAULT_BUDGET, EngineBinding, RingHostConfig};
pub use host::RingHost;

#[cfg(target_os = "linux")]
pub use carrier::{DATAGRAM_FRAME_MAX, ENGINE_DRAIN, ROUTE_WAIT, RingCarrier, SINK_LIMIT_FLOOR};
#[cfg(target_os = "linux")]
pub use delegated::RING_ATTACH_BOUND;
#[cfg(target_os = "linux")]
pub use linux::INGRESS_BASE;

/// **The ring's hold is below the receivers' silence bound** (channel.md §14.9, §15.7, §13.12 items
/// 83 and 86). While a ring's writer waits for a reader that has stopped reading it writes no frame
/// and no checkpoint, and a receiver ends its session `Unverifiable` after `UNVERIFIED_MAX` (3 s)
/// without a verified checkpoint, so the wait must end, by demoting that reader, first: the hold,
/// plus two watchdog looks (the writer looks at least that often and books a blocked interval one
/// survey late), plus one checkpoint period (the oldest frame no checkpoint has listed is up to a
/// period older than the stall; the default one, a longer period is item 86's limit), is under
/// the bound; so is a relay ring's. Not a timing test: a constant that grows past the bound stops
/// the build, as `STREAM_HOLD_MAX` is held under `STREAM_STALL`.
#[cfg(target_os = "linux")]
const _: () = assert!(
    ndn_face_shm::RING_HOLD_MAX.as_millis()
        + 2 * ndn_face_shm::RING_WATCHDOG.as_millis()
        + ndn_heap::CHECKPOINT_DEFAULT.as_millis()
        < ndn_heap::UNVERIFIED_MAX.as_millis()
        && ndn_face_shm::RING_RELAY_HOLD_MAX.as_millis()
            + 2 * ndn_face_shm::RING_WATCHDOG.as_millis()
            + ndn_heap::CHECKPOINT_DEFAULT.as_millis()
            < ndn_heap::UNVERIFIED_MAX.as_millis(),
    "a ring writer's hold on a reader must end before the receivers' silence bound: lower \
     RING_HOLD_MAX or RING_RELAY_HOLD_MAX (an audience reader that stops reading would end every \
     other reader's session)"
);
