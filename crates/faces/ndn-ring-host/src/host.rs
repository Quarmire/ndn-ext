//! [`RingHost`]: the [`CarrierHost`] over `ndn-face-shm`'s ring pair.

use ndn_foundation_types::Name;
use ndn_heap::{CarrierFuture, CarrierHost, RingAttached, RingOffered, RingRefused};

use crate::config::{EngineBinding, RingHostConfig};

/// Why a ring cannot run here, on a target that has no rings.
#[cfg(not(target_os = "linux"))]
const NOT_LINUX: &str = "this platform has no shared-memory channel rings (they need Linux's \
     eventfd and memfd seals): use the shared-memory plane through the forwarder, channel.md §14.14";

/// A host of same-host channel rings for `ndn-heap` nodes (SHAPES-RING §4.1).
///
/// Give it to a node with `NodeHandle::attach_ring_host`: the node's asks then list the ring
/// carrier, every channel it sends in a mode other than `Ask` is offered a ring through
/// [`offer_ring`](CarrierHost::offer_ring), and a session that offers a ring on this host is
/// [attached](CarrierHost::attach_ring) and read by the node itself, with no face added to any
/// forwarder.
///
/// * **With an [`EngineBinding`]** the host's forwarder reads each ring it offers and carries the
///   frames to the receivers that are not on the ring (links, other apps): topology (a) of
///   SHAPES-RING §5.2. **Without one** the rings serve local readers only (topology (c)): a
///   receiver that is not on the ring gets nothing from this host.
/// * **The host owns its rings' ends**, and they drop with it: [`close`](Self::close) (and drop)
///   ends every ring, each with its end-of-stream frame, whoever still holds the carrier.
/// * **Sockets** are the ring directory's, `$XDG_RUNTIME_DIR/ndn/ring/` (`ndn-face-shm`'s checked
///   directory, mode 0700, same user only); the host makes none of its own and has no fallback to
///   another directory: where the directory cannot be trusted, offering and attaching are refused
///   [`Unavailable`](RingRefused::Unavailable) with the reason and what to do.
/// * **Linux only.** On any other target the host compiles and refuses both calls
///   [`Unavailable`](RingRefused::Unavailable) ("use the shared-memory plane through the
///   forwarder, channel.md §14.14"); do not give such a host to a node that has peers on Linux
///   (its asks would list a ring it cannot attach to).
pub struct RingHost {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    config: RingHostConfig,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    binding: Option<EngineBinding>,
    #[cfg(target_os = "linux")]
    state: crate::linux::State,
}

impl RingHost {
    /// A host with `config`; `binding`: the forwarder that reads its rings, if it is in this
    /// process.
    pub fn new(config: RingHostConfig, binding: Option<EngineBinding>) -> RingHost {
        RingHost {
            #[cfg(target_os = "linux")]
            state: crate::linux::State::new(&config),
            config,
            binding,
        }
    }

    /// Whether this target runs rings (Linux).
    pub const fn available() -> bool {
        cfg!(target_os = "linux")
    }

    /// The host's configuration.
    pub fn config(&self) -> &RingHostConfig {
        &self.config
    }
}

impl std::fmt::Debug for RingHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingHost")
            .field("budget", &self.config.budget)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl CarrierHost for RingHost {
    fn offer_ring(
        &self,
        ring: &Name,
        route: u64,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<RingOffered, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move { crate::linux::offer(self, &ring, route, frame_max).await })
    }

    fn attach_ring(
        &self,
        ring: &Name,
        secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move { crate::linux::attach(self, &ring, secret).await })
    }
}

#[cfg(not(target_os = "linux"))]
impl CarrierHost for RingHost {
    fn offer_ring(
        &self,
        _ring: &Name,
        _route: u64,
        _frame_max: usize,
    ) -> CarrierFuture<'_, Result<RingOffered, RingRefused>> {
        Box::pin(async { Err(RingRefused::Unavailable(NOT_LINUX.to_owned())) })
    }

    fn attach_ring(
        &self,
        _ring: &Name,
        _secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>> {
        Box::pin(async { Err(RingRefused::Unavailable(NOT_LINUX.to_owned())) })
    }
}

#[cfg(target_os = "linux")]
impl RingHost {
    pub(crate) fn state(&self) -> &crate::linux::State {
        &self.state
    }

    pub(crate) fn binding(&self) -> Option<&EngineBinding> {
        self.binding.as_ref()
    }

    /// The live ring named `name` this host offered: its carrier.
    pub fn ring(&self, name: &Name) -> Option<std::sync::Arc<crate::RingCarrier>> {
        self.state.rings.get(name)
    }

    /// Every live ring this host offered.
    pub fn rings(&self) -> Vec<std::sync::Arc<crate::RingCarrier>> {
        self.state.rings.all()
    }

    /// End the ring named `name` now ([`RingCarrier::end`](crate::RingCarrier::end)); its readers
    /// read the end of stream. Returns whether there was one.
    pub fn end_ring(&self, name: &Name) -> bool {
        self.state.rings.get(name).is_some_and(|ring| ring.end())
    }

    /// End every ring of the host, and offer no more: what drop does. The nodes that hold the
    /// rings' carriers are refused [`Closed`](ndn_heap::CarrierRefused::Closed) from here on, so
    /// close the host after the nodes that use it.
    pub fn close(&self) {
        self.state
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
        for ring in self.state.rings.all() {
            ring.end();
        }
    }

    /// Octets of ring capacity the host's rings hold now.
    pub fn budget_used(&self) -> u64 {
        self.state.budget.used()
    }
}

#[cfg(target_os = "linux")]
impl Drop for RingHost {
    fn drop(&mut self) {
        self.close();
    }
}
