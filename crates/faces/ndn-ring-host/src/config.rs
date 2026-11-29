//! What a [`RingHost`](crate::RingHost) is built from.

use ndn_engine::ForwarderEngine;
use ndn_transport::FaceId;

/// How much ring capacity a host may hold at once: 1 GiB (SHAPES-RING §3.6). A ring's capacity is
/// what its two lanes map: about 2.4 MB for the datagram lane of a 9,000-octet channel frame and
/// 4.1 MB for the stream lane, so about 160 rings; the regions are sparse and what is resident is
/// only what frames touched.
pub const DEFAULT_BUDGET: u64 = 1 << 30;

/// What a host is configured with.
#[derive(Clone, Debug)]
pub struct RingHostConfig {
    /// The most octets of ring capacity the host's rings hold together
    /// ([`DEFAULT_BUDGET`]). A ring that would pass it is refused
    /// `Unavailable("the host's ring budget is spent: close channels or raise
    /// RingHostConfig::budget")`; a ring that closes gives its capacity back. The budget is the
    /// host's own, not the process's: two hosts in one process each have theirs.
    pub budget: u64,
    /// The clocks the flow control of every ring's stream lane runs on (how long the writer waits
    /// for a reader that does not read before it demotes it, and for how long it stays demoted).
    /// The defaults are the specification's (10 s, 60 s doubling to an hour); a test shortens them.
    #[cfg(target_os = "linux")]
    pub timing: ndn_face_shm::RingTiming,
}

impl Default for RingHostConfig {
    fn default() -> Self {
        Self {
            budget: DEFAULT_BUDGET,
            #[cfg(target_os = "linux")]
            timing: ndn_face_shm::RingTiming::default(),
        }
    }
}

/// The forwarder that carries the host's rings to links, when it is in this process (SHAPES-RING
/// §5.2, topology (a): the holder embeds the engine).
///
/// Each ring the host offers is read by one face of `engine` (the ring's one **relay** reader:
/// it holds the ring's relay secret, which the host made and never gives out) and bound with
/// `SideTable::bind_ring`, so that the session Data the node answers with, labelled with the
/// channel's id, installs a route sourced at the ring: the engine's forwarder then reads both
/// lanes and carries the frames to every receiver that is not on the ring, and tells the ring (in
/// words of the relay reader's page) when no sink has room, which datagram size every sink takes,
/// and each `Keep` and `Unsub` that reached the route.
#[derive(Clone)]
pub struct EngineBinding {
    /// The forwarder.
    pub engine: ForwarderEngine,
    /// The node's own face on `engine`: the face its session Data leaves from (the connection
    /// `NodeHandle::attach_forwarder` is given). Only Data arriving from this face installs the
    /// route of a bound ring (`SideTable::bind_ring`'s registrant rule), so a process that is not
    /// the node cannot divert the ring's route.
    pub registrant: FaceId,
}

impl std::fmt::Debug for EngineBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineBinding")
            .field("registrant", &self.registrant)
            .finish_non_exhaustive()
    }
}
