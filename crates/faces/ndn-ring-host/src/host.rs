//! [`RingHost`]: the [`CarrierHost`] over `ndn-face-shm`'s ring pair.

use ndn_foundation_types::Name;
use ndn_heap::{
    CarrierFuture, CarrierHost, DelegatedOffered, RelayBound, RelayRingOffered, RingAttached,
    RingOffered, RingRefused,
};

use crate::config::{EngineBinding, RingHostConfig};

/// Why a ring cannot be offered here, on a target that has no rings.
#[cfg(not(target_os = "linux"))]
const NOT_LINUX: &str = "this platform cannot offer shared-memory channel rings (they need Linux's \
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
/// * **Linux only.** On any other target the host compiles. [`offer_ring`](CarrierHost::offer_ring)
///   is refused [`Unavailable`](RingRefused::Unavailable) ("use the shared-memory plane through
///   the forwarder, channel.md §14.14"); [`attach_ring`](CarrierHost::attach_ring) answers
///   [`NotHere`](RingRefused::NotHere), so a node there that a Linux sender offers a ring to
///   falls back to the route and is an ordinary route receiver. Such a node may hold a host: its
///   asks list the ring carrier and the fallback costs nothing.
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

    fn attach_witness(
        &self,
        ring: &Name,
        secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move { crate::linux::attach_witness(self, &ring, secret).await })
    }

    fn attach_relay(
        &self,
        ring: &Name,
        secret: [u8; 32],
        relay_secret: [u8; 32],
        route: u64,
    ) -> CarrierFuture<'_, Result<RelayBound, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move {
            crate::delegated::attach_relay(self, &ring, secret, relay_secret, route).await
        })
    }

    fn offer_delegated(
        &self,
        ring: &Name,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<DelegatedOffered, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move { crate::delegated::offer_delegated(self, &ring, frame_max).await })
    }

    fn offer_relay_ring(
        &self,
        ring: &Name,
        route: u64,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<RelayRingOffered, RingRefused>> {
        let ring = ring.clone();
        Box::pin(
            async move { crate::delegated::offer_relay_ring(self, &ring, route, frame_max).await },
        )
    }

    fn bar_route(&self, route: u64) -> CarrierFuture<'_, Result<(), RingRefused>> {
        Box::pin(async move { crate::delegated::bar_route(self, route).await })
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
        // A Linux sender's ring offered to this node: there is no ring here to attach, so fall
        // back to the route (the heap then makes this node an ordinary route receiver).
        Box::pin(async { Err(RingRefused::NotHere) })
    }

    fn attach_relay(
        &self,
        _ring: &Name,
        _secret: [u8; 32],
        _relay_secret: [u8; 32],
        _route: u64,
    ) -> CarrierFuture<'_, Result<RelayBound, RingRefused>> {
        Box::pin(async { Err(RingRefused::Unavailable(NOT_LINUX.to_owned())) })
    }

    fn offer_delegated(
        &self,
        _ring: &Name,
        _frame_max: usize,
    ) -> CarrierFuture<'_, Result<DelegatedOffered, RingRefused>> {
        Box::pin(async { Err(RingRefused::Unavailable(NOT_LINUX.to_owned())) })
    }

    fn offer_relay_ring(
        &self,
        _ring: &Name,
        _route: u64,
        _frame_max: usize,
    ) -> CarrierFuture<'_, Result<RelayRingOffered, RingRefused>> {
        Box::pin(async { Err(RingRefused::Unavailable(NOT_LINUX.to_owned())) })
    }

    fn bar_route(&self, _route: u64) -> CarrierFuture<'_, Result<(), RingRefused>> {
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

/// Compiled for non-Linux targets only (`cargo check --tests --target aarch64-apple-darwin`); it
/// was never run: this workstation has no macOS to run it on.
#[cfg(all(test, not(target_os = "linux")))]
mod non_linux_tests {
    use super::*;

    fn host() -> RingHost {
        RingHost::new(RingHostConfig::default(), None)
    }

    fn name() -> Name {
        "/ring-host-test/non-linux/ring".parse().unwrap()
    }

    /// A Linux sender's ring is offered to this node: the node falls back to the route, so the
    /// answer is `NotHere` (the heap makes it an ordinary route receiver), never `Unavailable`.
    #[tokio::test]
    async fn an_offered_ring_falls_back_to_the_route() {
        let refused = host().attach_ring(&name(), [7; 32]).await.err();
        assert_eq!(refused, Some(RingRefused::NotHere));
    }

    /// This host cannot make a ring: it says so and where to go instead.
    #[tokio::test]
    async fn offering_a_ring_is_unavailable_and_points_at_the_shm_plane() {
        match host().offer_ring(&name(), 1, 1_000).await.err() {
            Some(RingRefused::Unavailable(why)) => assert!(why.contains("§14.14"), "{why}"),
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }
}
