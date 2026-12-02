//! Shared-memory NDN faces (desktop Unix) — unique to ndn-rs
//! among NDN implementations. A POSIX `shm_open` region carries a lock-free
//! SPSC ring per direction; named FIFOs drive the wakeup path.
//!
//! `ShmFace` is the engine side (register with `ForwarderEngine::add_face`);
//! `ShmHandle` is the application side.
//!
//! **Channel lanes.** An anonymous face made with [`spsc::SpscFace::create_anon_channel`]
//! also carries channel frames (channel.md §14.14), on two ring pairs of their own beside the
//! NDN rings (a stream lane and a datagram lane), once the app has opened them
//! ([`spsc::SpscHandle::open_channel`]): the one plane carries a node's packets and frames,
//! a full stream lane holds only the stream, and no NDN packet waits behind a channel frame.
//!
//! ```no_run
//! # use ndn_face_shm::{ShmFace, ShmHandle};
//! # use ndn_transport::FaceId;
//! let face = ShmFace::create(FaceId(5), "myapp").unwrap();
//! let handle = ShmHandle::connect("myapp").unwrap();
//! ```

// OS-I/O leaf crate: it owns the raw syscall / mmap / FFI boundary, so
// unsafe is inherent here. Denied workspace-wide, allowed in this crate.
#![allow(unsafe_code)]

#[cfg(unix)]
pub mod spsc;

/// The ring carrier: the broadcast ring as a face, and what it is found, gated and served by.
/// Linux only: the ring's wake is an eventfd that no reader ever reads (SHAPES-RING §3.1), and its
/// seals are memfd seals (`channel.md` §13.12 item 19a).
#[cfg(target_os = "linux")]
pub mod ring_carrier;

/// The directory a ring's control socket lives in, `$XDG_RUNTIME_DIR/ndn/ring/`: validated (owned
/// by this user, mode `0700`, no symlinks) and created when absent; refused, not defaulted, when it
/// cannot be made safe.
#[cfg(target_os = "linux")]
pub mod ring_dir;

/// Re-export of [`spsc::slot_size_for_mtu`] for callers that don't depend
/// on the `spsc` submodule directly.
#[cfg(unix)]
pub fn slot_size_for_mtu(mtu: usize) -> u32 {
    spsc::slot_size_for_mtu(mtu)
}

#[derive(Debug, thiserror::Error)]
pub enum ShmError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SHM name contains an interior NUL byte")]
    InvalidName,
    #[error("SHM region has wrong magic number (stale or wrong name?)")]
    InvalidMagic,
    /// The region is a ring of another layout version than this build's: the two ends are of
    /// different builds and would read each other's slots at the wrong offsets.
    #[error(
        "the SHM region is of ring layout {found} and this build reads layout {ours}: the \
         forwarder and this client are of different builds; update the older of the two"
    )]
    LayoutSkew { found: u8, ours: u8 },
    #[error("SHM region header declares an invalid geometry (zero/oversized capacity or slot)")]
    InvalidGeometry,
    #[error("packet exceeds the SHM slot size")]
    PacketTooLarge,
    /// The ring's other end is gone: its process ended (or it dropped its end) while this end
    /// waited for room. Nothing more can be sent; reconnect to a live peer.
    #[error(
        "the ring's peer is gone: its process ended while this end waited for room in the ring; \
         nothing more can be sent on it, so reconnect to a live peer"
    )]
    PeerGone,
    #[error("SHM face closed (peer died or cancelled)")]
    Closed,
    /// The ring's owner answered the handoff with a refusal instead of the ring: it has no
    /// place for another reader, or could not set one up. The text is the owner's reason
    /// and says what to do.
    #[error("the ring's owner refused the attach: {0}")]
    Refused(String),
}

#[cfg(unix)]
pub type ShmFace = spsc::SpscFace;

#[cfg(unix)]
pub type ShmHandle = spsc::SpscHandle;

/// Capability-scoped (fd-passed) control-socket handshake — the G11 "Option A"
/// path that replaces named SHM objects/FIFOs. [`mint_token`] mints the
/// one-time capability; the engine serves the face's fds with [`serve_fd_handoff`];
/// the client receives them with [`connect_fd_handoff`].
#[cfg(unix)]
pub use spsc::{
    ShmToken, connect_fd_handoff, control_socket_path, mint_token, serve_fd_handoff,
    serve_fd_handoff_loop,
};

/// Zero-copy large-buffer passing (G11 increment 3): a [`SharedBuffer`] holds a
/// large opaque payload in anonymous shared memory; [`send_fds`]/[`recv_fds`]
/// hand its fd between processes for in-place (no-copy) consumption.
#[cfg(unix)]
pub use spsc::{SharedBuffer, SharedBufferReader, recv_fds, send_fds};

/// Mutual authentication over a control socket (both ends prove the token).
#[cfg(unix)]
pub use spsc::{mutual_auth_client, mutual_auth_server};

/// Broadcast ring (sealed): one producer, N read-only consumers, each with its own cursor. Its
/// **datagram lane** is lossy: a reader that lags by more than the lane's slots is lapped (DropOld)
/// and never blocks the producer or its peers. Its **stream lane** is reliable: the producer is
/// held by its slowest live reader, a reader that holds it for 2 s is demoted (60 s doubling to
/// 1 h, told it lost frames) and the others flow. The SHM transport for fan-out live streams (e.g.
/// NDF Spark) and for a channel's frames between processes of a host — kernel-RO data + per-consumer
/// registry. Linux only, as is the ring carrier.
#[cfg(target_os = "linux")]
pub use spsc::{
    BroadcastReader, BroadcastWriter, RING_HOLD_FRESH, RING_HOLD_MAX, RING_LOSSY_BASE,
    RING_LOSSY_MAX, RING_MAX_READERS, RING_READMIT_WITHIN, RING_RELAY_HOLD_MAX, RING_WATCHDOG,
    RingAccess, RingFds, RingRole, RingTiming, STREAM_FRAME_MAX, STREAM_SLOT_SIZE, STREAM_SLOTS,
    StreamGap, StreamItem, StreamRefusal, connect_broadcast_handoff, connect_broadcast_handoff_as,
    serve_broadcast_handoff,
};

/// The channel ring as a face ([`ring_carrier`]).
#[cfg(target_os = "linux")]
pub use ring_carrier::{
    FDS_PER_RING_PLACE, FDS_PER_RING_READER, FDS_PER_RING_WRITER, RelayView, RingBudget,
    RingConfig, RingError, RingFace, RingSecret, RingStats,
};
