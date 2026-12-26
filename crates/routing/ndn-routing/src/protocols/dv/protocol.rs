//! `DvProtocol` — ndn-dv top-level [`RoutingProtocol`] implementation.
//!
//! Owns the three pure-logic modules ([`DvSync`], [`DvRib`],
//! [`PrefixTable`]) and orchestrates them under a single tokio task
//! tree rooted at the engine-supplied [`CancellationToken`].
//!
//! Hybrid engine integration: [`DiscoveryProtocol`] for Sync I/O
//! (passive face binding, per-face fan-out), `ndn-app` Consumer/Producer
//! for named-Data Adv / Pfx fetch+serve.

use portable_atomic::AtomicU64;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::{Consumer, DEFAULT_INTEREST_LIFETIME, Producer};
use ndn_discovery::{
    DiscoveryContext, DiscoveryProtocol, InboundMeta, NeighborTableView, ProtocolId,
};
use ndn_engine::observability::targets as t;
use ndn_engine::rib::RibRoute;
use ndn_engine::{
    ConfigError, ConfigUpdate, ForwarderEngine, ReadvertiseDestination, ReadvertisedPrefixes,
    RoutingHandle, RoutingProtocol, RoutingProtocolStatus,
};
use ndn_face::local::InProcHandle;
use ndn_mgmt_wire::control_parameters::origin;
use ndn_mgmt_wire::control_parameters::route_flags;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

use crate::protocols::dv::fib::{FibUpdate, NextHop, compute_fib_updates};
use crate::protocols::dv::pfx_sync::DvPfxSync;
use crate::protocols::dv::prefix::PrefixTable;
use crate::protocols::dv::rib::DvRib;
use crate::protocols::dv::signing::DvTrustHandle;
use crate::protocols::dv::sync::{DvSync, DvSyncError, SyncKind};
use crate::protocols::dv::tlv::{Advertisement, PrefixOpList};
use ndn_sync::NeighborAdvance;

/// Protocol identifier used in `DiscoveryProtocol::protocol_id`.
pub const DV_PROTOCOL_ID: ProtocolId = ProtocolId("ndn-dv");

/// How long a passive-incoming face remains a valid send target for
/// passive Sync Interest emission, in the absence of further passive
/// syncs from that face. Roughly 4× the default sync interval —
/// matches ndnd's "RouterDeadInterval" mental model for passive bindings.
const PASSIVE_FACE_TTL: Duration = Duration::from_secs(120);

/// Defaults match `ndnd/dv/config/config.go`.
#[derive(Clone, Debug)]
pub struct DvConfig {
    /// Network root prefix — used to build sync Interest names
    /// `/localhop/<network>/32=DV/32=ADS/{ACT,PSV}`.
    pub network: Name,
    pub router: Name,
    /// Router startup time in seconds since the Unix epoch, as ndnd's.
    /// Carried in Advertisement Data names as the `t=<boot>` component and
    /// inside the SVS v3 state vector. Other routers refuse one more than a
    /// day ahead of their clocks.
    pub boot: u64,
    /// ndnd's `AdvertSyncInterval`. Default 30 s.
    pub adv_sync_interval: Duration,
    /// Periodic prefix-sync broadcast when no change is pending.
    /// Default 30 s.
    pub pfx_sync_interval: Duration,
    /// Silent-neighbour timeout; on expiry the binding is dropped and
    /// routes via that neighbour are pruned. Default 60 s
    /// (≈ 2× sync interval, matching ndnd).
    pub router_dead_interval: Duration,
}

impl DvConfig {
    /// Construct a config with defaults matching ndnd.
    pub fn new(network: Name, router: Name, boot: u64) -> Self {
        Self {
            network,
            router,
            boot,
            adv_sync_interval: Duration::from_secs(30),
            pfx_sync_interval: Duration::from_secs(30),
            router_dead_interval: Duration::from_secs(60),
        }
    }
}

/// Top-level ndn-dv protocol. Composes the pure-logic building
/// blocks ([`DvSync`], [`DvRib`], [`PrefixTable`]) and registers
/// with the engine via [`RoutingProtocol`].
///
/// Wrap in `Arc` (returned from [`Self::with_io`]); the `Arc` is shared
/// between the engine's routing registry and any caller that needs
/// to introspect or drive the protocol (e.g. mgmt verb handlers).
pub struct DvProtocol {
    config: DvConfig,
    /// Runtime-mutable interval overrides for `verb::DVR_CONFIG`.
    /// `on_tick` reads these atomics rather than `self.config.*` so
    /// operators can edit cadence without restarting the forwarder.
    adv_sync_interval_ms: AtomicU64,
    pfx_sync_interval_ms: AtomicU64,
    router_dead_interval_ms: AtomicU64,
    sync: Arc<DvSync>,
    /// Shares the router boot timestamp with [`sync`] but tracks an
    /// independent sequence number (per SPEC.md §4: separate group).
    pfx_sync: Arc<DvPfxSync>,
    rib: Arc<DvRib>,
    prefix_table: Arc<PrefixTable>,
    /// Active + passive Sync Interest prefixes for `DiscoveryProtocol`.
    claimed: Vec<Name>,
    last_active_emit: Mutex<Option<Instant>>,
    last_passive_emit: Mutex<Option<Instant>>,
    last_pfx_emit: Mutex<Option<Instant>>,
    /// Set when our own advertisement changed (its seq advanced): the next
    /// tick emits active and passive Sync instead of waiting out
    /// `adv_sync_interval`.
    adv_changed: Arc<AtomicBool>,
    /// Set when our own prefix announcements changed, or another router's
    /// newer Prefix Data was applied, to relay that state: the next tick
    /// emits a Pfx Sync Interest instead of waiting out `pfx_sync_interval`.
    pfx_changed: Arc<AtomicBool>,
    /// Faces from which we recently received a passive Sync Interest;
    /// our passive Sync is sent back on these. Entries older than
    /// `PASSIVE_FACE_TTL` are pruned at emit time. Mirrors ndnd's
    /// `passive` neighbour-binding behaviour.
    passive_faces: RwLock<HashMap<FaceId, Instant>>,
    /// Notified when [`DvSync`] or [`DvPfxSync`] queued a fetch: the fetcher
    /// asks them for the next one, so what is no longer said is not fetched.
    fetch_queued: Arc<tokio::sync::Notify>,
    /// Caller supplies via [`with_io`](Self::with_io); consumed by
    /// `start()`. `None` disables the fetch task (test-only `new()`
    /// constructor).
    fetch_handle: Mutex<Option<InProcHandle>>,
    /// `None` disables the producer task.
    produce_handle: Mutex<Option<InProcHandle>>,
    /// Paired with `produce_handle`'s InProcFace; `start()` installs a
    /// FIB entry routing the advertisement-data prefix here.
    produce_face_id: Option<FaceId>,
    /// Sites mutating `DvRib`, `PrefixTable` or a neighbour's face
    /// binding call `notify_one()`; the recompute task awaits
    /// `notified()`. Its single permit keeps a change made while the
    /// task is busy from being lost.
    notify_recompute: Arc<tokio::sync::Notify>,
}

impl DvProtocol {
    /// No I/O wiring and no verification; `start()` will not spawn the
    /// fetcher/producer tasks.
    #[cfg(test)]
    pub(crate) fn new(config: DvConfig) -> Arc<Self> {
        let trust = crate::protocols::dv::signing::DvTrust::insecure(None);
        Self::build(config, None, None, None, trust.into())
    }

    /// The caller creates two [`ndn_face::local::InProcFace`] pairs
    /// (outgoing fetches, serving incoming fetches), installs the
    /// engine-side halves via [`ndn_engine::EngineBuilder::face`], and
    /// passes the application handles plus the producer face id here.
    /// `start()` installs a FIB entry routing `/localhop/<self>/32=DV/32=ADV`
    /// to the producer face. Once the engine is built it must be
    /// [`prepare`](Self::prepare)d too.
    pub fn with_io(
        config: DvConfig,
        fetch_handle: InProcHandle,
        produce_handle: InProcHandle,
        produce_face_id: FaceId,
        trust: DvTrustHandle,
    ) -> Arc<Self> {
        Self::build(
            config,
            Some(fetch_handle),
            Some(produce_handle),
            Some(produce_face_id),
            trust,
        )
    }

    /// Have `engine` leave DV's Data to DV to judge, whatever the forwarder
    /// itself trusts: what `fetch_face` asks for is handed over unvalidated
    /// and never answered from the Content Store, and the Prefix Data other
    /// routers fetch through this one is carried in transit, unvalidated and
    /// uncached.
    pub fn prepare(&self, engine: &ForwarderEngine, fetch_face: FaceId) {
        engine.set_consumer_validates(fetch_face, true);
        let prefix_data = DvPfxSync::group_prefix(&self.config.network);
        if let Some(validator) = engine.validator() {
            let held = validator.keyring().context_for(&prefix_data);
            if !held.namespace().is_empty() {
                warn!(
                    target: t::ROUTING_DV,
                    network = %self.config.network, trusted_prefix = %held.namespace(),
                    "DV: the network lies in a trusted prefix this node holds, so its forwarder \
                     validates by that prefix's rules the Prefix Data other routers fetch through \
                     this one, and may refuse it; name the DV network outside it",
                );
            }
        }
        engine.transit().add(&prefix_data, || {});
    }

    fn build(
        config: DvConfig,
        fetch_handle: Option<InProcHandle>,
        produce_handle: Option<InProcHandle>,
        produce_face_id: Option<FaceId>,
        trust: DvTrustHandle,
    ) -> Arc<Self> {
        let sync = Arc::new(DvSync::with_trust(
            config.network.clone(),
            config.router.clone(),
            config.boot,
            Arc::clone(&trust),
        ));
        let pfx_sync = Arc::new(DvPfxSync::with_trust(
            config.network.clone(),
            config.router.clone(),
            config.boot,
            trust,
        ));
        let rib = Arc::new(DvRib::new(config.router.clone()));
        // The first advertisement (just this router) is published at seq 1.
        sync.publish(&rib.produce_advertisement());
        let prefix_table = Arc::new(PrefixTable::new(config.router.clone()));
        let claimed = vec![sync.active_sync_prefix(), sync.passive_sync_prefix()];
        let adv_ms = config.adv_sync_interval.as_millis() as u64;
        let pfx_ms = config.pfx_sync_interval.as_millis() as u64;
        let dead_ms = config.router_dead_interval.as_millis() as u64;
        Arc::new(Self {
            config,
            adv_sync_interval_ms: AtomicU64::new(adv_ms),
            pfx_sync_interval_ms: AtomicU64::new(pfx_ms),
            router_dead_interval_ms: AtomicU64::new(dead_ms),
            sync,
            pfx_sync,
            rib,
            prefix_table,
            claimed,
            last_active_emit: Mutex::new(None),
            last_passive_emit: Mutex::new(None),
            last_pfx_emit: Mutex::new(None),
            adv_changed: Arc::new(AtomicBool::new(false)),
            pfx_changed: Arc::new(AtomicBool::new(false)),
            passive_faces: RwLock::new(HashMap::new()),
            fetch_queued: Arc::new(tokio::sync::Notify::new()),
            fetch_handle: Mutex::new(fetch_handle),
            produce_handle: Mutex::new(produce_handle),
            produce_face_id,
            notify_recompute: Arc::new(tokio::sync::Notify::new()),
        })
    }

    pub fn config(&self) -> &DvConfig {
        &self.config
    }

    pub fn sync(&self) -> &Arc<DvSync> {
        &self.sync
    }

    pub fn pfx_sync(&self) -> &Arc<DvPfxSync> {
        &self.pfx_sync
    }

    pub fn rib(&self) -> &Arc<DvRib> {
        &self.rib
    }

    pub fn prefix_table(&self) -> &Arc<PrefixTable> {
        &self.prefix_table
    }

    fn classify_sync_interest(&self, raw: &Bytes) -> Option<SyncKind> {
        let interest = Interest::decode(raw.clone()).ok()?;
        let name = &interest.name;
        if name.has_prefix(&self.sync.active_sync_prefix()) {
            Some(SyncKind::Active)
        } else if name.has_prefix(&self.sync.passive_sync_prefix()) {
            Some(SyncKind::Passive)
        } else {
            None
        }
    }

    /// Per SPEC §4 *Advertisement Broadcast*, active syncs go to
    /// "neighbours explicitly registered" — every neighbour the
    /// engine's `NeighborTable` knows about.
    fn emit_active_sync(&self, neighbors: &Arc<dyn NeighborTableView>, ctx: &dyn DiscoveryContext) {
        let Some(interest) = self.sync.build_sync_interest(SyncKind::Active) else {
            return;
        };
        let all = neighbors.all();
        if all.is_empty() {
            trace!(target: t::ROUTING_DV, "no neighbours — skipping active sync emission");
            return;
        }
        for neighbor in &all {
            for (face_id, _, _) in &neighbor.faces {
                ctx.send_on(*face_id, interest.clone());
                trace!(
                    target: t::ROUTING_DV,
                    neighbor = %neighbor.node_name,
                    face = face_id.0,
                    "active sync sent",
                );
            }
        }
    }

    /// Drop the neighbours silent for `router_dead_interval`: their bindings,
    /// the routes through them, and the FIB entries their advertisements
    /// were fetched by.
    fn drop_dead_neighbors(&self, now: Instant, ctx: &dyn DiscoveryContext) {
        let interval = Duration::from_millis(self.router_dead_interval_ms.load(Ordering::Relaxed));
        for neighbor in self.sync.dead_neighbors(now, interval) {
            debug!(
                target: t::ROUTING_DV,
                neighbor = %neighbor,
                "neighbour timed out; dropping it and the routes through it",
            );
            if let Some(face) = self.sync.forget_neighbor(&neighbor) {
                let adv_prefix = DvSync::peer_advertisement_data_prefix(&neighbor);
                ctx.remove_fib_entry(&adv_prefix, face, DV_PROTOCOL_ID);
            }
            self.rib.remove_neighbor(&neighbor);
            self.notify_recompute.notify_one();
        }
    }

    #[cfg(test)]
    pub(crate) fn build_adv_data_response(&self, requested: &Name) -> Option<Bytes> {
        build_adv_data_response(&self.sync, requested)
    }

    /// Pfx Sync emission lives here in `on_tick` rather than in a
    /// separate tokio task so we don't share the fetch `Consumer`
    /// between fetch-and-await flow and fire-and-forget send (which
    /// could leak Nack responses into a concurrent fetch's recv path).
    fn emit_pfx_sync(&self, neighbors: &Arc<dyn NeighborTableView>, ctx: &dyn DiscoveryContext) {
        let Some(interest) = self.pfx_sync.build_sync_interest() else {
            return;
        };
        let all = neighbors.all();
        if all.is_empty() {
            return;
        }
        for neighbor in &all {
            for (face_id, _, _) in &neighbor.faces {
                ctx.send_on(*face_id, interest.clone());
            }
        }
    }

    /// Build and fan-out a passive Sync Interest to every face we've
    /// recently received passive syncs from. Per SPEC §4 *Advertisement
    /// Broadcast*: "Passive Advertisement Sync Interests are sent to
    /// all neighbours, on the incoming face of the neighbour's Sync
    /// Interest." Expired bindings (`PASSIVE_FACE_TTL`) are pruned
    /// in place.
    fn emit_passive_sync(&self, ctx: &dyn DiscoveryContext) {
        let now = ctx.now();
        let mut passive = self
            .passive_faces
            .write()
            .expect("DvProtocol::passive_faces poisoned");
        passive.retain(|_face, last_seen| now.duration_since(*last_seen) < PASSIVE_FACE_TTL);
        if passive.is_empty() {
            trace!(target: t::ROUTING_DV, "no passive faces — skipping passive sync emission");
            return;
        }
        let Some(interest) = self.sync.build_sync_interest(SyncKind::Passive) else {
            return;
        };
        for face_id in passive.keys() {
            ctx.send_on(*face_id, interest.clone());
            trace!(
                target: t::ROUTING_DV,
                face = face_id.0,
                "passive sync sent",
            );
        }
    }
}

impl DiscoveryProtocol for DvProtocol {
    fn protocol_id(&self) -> ProtocolId {
        DV_PROTOCOL_ID
    }

    fn claimed_prefixes(&self) -> &[Name] {
        &self.claimed
    }

    fn on_face_up(&self, _face_id: FaceId, _ctx: &dyn DiscoveryContext) {
        // Active sync to the new face emits on the next `on_tick`
        // once the engine's NeighborTable surfaces it.
    }

    fn on_face_down(&self, face_id: FaceId, _ctx: &dyn DiscoveryContext) {
        self.sync.face_down(face_id);
        let mut passive = self
            .passive_faces
            .write()
            .expect("DvProtocol::passive_faces poisoned");
        passive.remove(&face_id);
    }

    fn on_inbound(
        &self,
        raw: &Bytes,
        incoming_face: FaceId,
        _meta: &InboundMeta,
        ctx: &dyn DiscoveryContext,
    ) -> bool {
        let Some(kind) = self.classify_sync_interest(raw) else {
            return false; // not a sync Interest; let the pipeline handle it.
        };

        let receipt = match self.sync.process_sync_interest(raw, incoming_face, kind) {
            Ok(r) => r,
            Err(e) => {
                debug!(
                    target: t::ROUTING_DV,
                    face = incoming_face.0,
                    err = %e,
                    "Sync Interest not taken",
                );
                // These are dealt with; the pipeline sees the malformed.
                return matches!(e, DvSyncError::Own | DvSyncError::Refused(_));
            }
        };

        for fetch in &receipt.fetches {
            debug!(
                target: t::ROUTING_DV,
                neighbor = %fetch.name,
                boot = fetch.boot,
                seq = fetch.seq,
                "neighbour advertisement not applied — Adv Data fetch queued",
            );
            self.fetch_queued.notify_one();
        }
        for change in &receipt.face_changes {
            debug!(
                target: t::ROUTING_DV,
                neighbor = %change.neighbor,
                old = ?change.old_face.map(|f| f.0),
                new = change.new_face.0,
                active = change.now_active,
                "neighbour face binding changed",
            );
            // Install (or rebind) a bootstrap FIB entry that routes
            // the peer's Advertisement Data fetches to the face the
            // sync arrived on. Without this, the first
            // `consumer.fetch(/localhop/<peer>/DV/ADV/...)` in
            // `fetcher_loop` has no FIB entry. ndnd achieves the same
            // via /localhop multicast across all neighbour faces;
            // we install per-peer for spec-precise routing.
            let adv_prefix = DvSync::peer_advertisement_data_prefix(&change.neighbor);
            if let Some(old) = change.old_face
                && old != change.new_face
            {
                ctx.remove_fib_entry(&adv_prefix, old, DV_PROTOCOL_ID);
            }
            ctx.add_fib_entry(&adv_prefix, change.new_face, 0, DV_PROTOCOL_ID);
        }
        // Routes through a neighbour follow its face binding.
        if !receipt.face_changes.is_empty() {
            self.notify_recompute.notify_one();
        }

        // Remember passive-incoming faces so subsequent ticks fan
        // our own passive syncs back on them.
        if kind == SyncKind::Passive {
            let mut passive = self
                .passive_faces
                .write()
                .expect("DvProtocol::passive_faces poisoned");
            passive.insert(incoming_face, ctx.now());
        }
        true
    }

    fn on_tick(&self, now: Instant, ctx: &dyn DiscoveryContext) {
        self.drop_dead_neighbors(now, ctx);
        let interval = Duration::from_millis(self.adv_sync_interval_ms.load(Ordering::Relaxed));
        let neighbors = ctx.neighbors();
        // A new advertisement is announced at once, actively and passively.
        let adv_changed = self.adv_changed.swap(false, Ordering::AcqRel);

        let should_send_active = adv_changed
            || self
                .last_active_emit
                .lock()
                .expect("DvProtocol::last_active_emit poisoned")
                .is_none_or(|t| now.duration_since(t) >= interval);
        if should_send_active {
            self.emit_active_sync(&neighbors, ctx);
            *self.last_active_emit.lock().unwrap() = Some(now);
        }

        let should_send_passive = adv_changed
            || self
                .last_passive_emit
                .lock()
                .expect("DvProtocol::last_passive_emit poisoned")
                .is_none_or(|t| now.duration_since(t) >= interval);
        if should_send_passive {
            self.emit_passive_sync(ctx);
            *self.last_passive_emit.lock().unwrap() = Some(now);
        }

        let pfx_interval = Duration::from_millis(self.pfx_sync_interval_ms.load(Ordering::Relaxed));
        let should_send_pfx = self.pfx_changed.swap(false, Ordering::AcqRel)
            || self
                .last_pfx_emit
                .lock()
                .expect("DvProtocol::last_pfx_emit poisoned")
                .is_none_or(|t| now.duration_since(t) >= pfx_interval);
        if should_send_pfx {
            self.emit_pfx_sync(&neighbors, ctx);
            *self.last_pfx_emit.lock().unwrap() = Some(now);
        }
    }

    fn tick_interval(&self) -> Duration {
        // Poll at 1 s; emissions are gated above by the sync intervals,
        // or sent at the next tick after our advertisement or prefixes change.
        Duration::from_secs(1)
    }
}

impl RoutingProtocol for DvProtocol {
    fn origin(&self) -> u64 {
        ndn_mgmt_wire::control_parameters::origin::DVR
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    /// Counter shape mirrors ndnd's `dv status`
    /// (`ndnd/tools/dvc/dvc_status.go`): network / router /
    /// RIB-entries / neighbour count / FIB-entries.
    /// The same struct backs `verb::DVR_STATUS` and the GET half of
    /// `verb::DVR_CONFIG`, so runtime-mutable intervals
    /// (`adv_sync_secs`, `pfx_sync_secs`, `router_dead_secs`) ride
    /// in `fields`.
    fn status(&self) -> RoutingProtocolStatus {
        let rib_size = self.rib.snapshot().len();
        let neighbor_count = self.sync.tracked_neighbor_count();
        let pfx_table_size = self.prefix_table.snap().adds.len();

        let mut s = RoutingProtocolStatus::empty(ndn_mgmt_wire::control_parameters::origin::DVR);
        s.network = Some(self.config.network.clone());
        s.router = Some(self.config.router.clone());
        s.fields
            .insert("boot".to_owned(), self.sync.boot().to_string());
        s.fields
            .insert("adv_seq".to_owned(), self.sync.current_seq().to_string());
        s.fields.insert(
            "pfx_seq".to_owned(),
            self.pfx_sync.current_seq().to_string(),
        );
        s.fields
            .insert("trust".to_owned(), self.sync.trust().mode().to_owned());
        s.fields.insert(
            "adv_sync_secs".to_owned(),
            (self.adv_sync_interval_ms.load(Ordering::Relaxed) / 1000).to_string(),
        );
        s.fields.insert(
            "pfx_sync_secs".to_owned(),
            (self.pfx_sync_interval_ms.load(Ordering::Relaxed) / 1000).to_string(),
        );
        s.fields.insert(
            "router_dead_secs".to_owned(),
            (self.router_dead_interval_ms.load(Ordering::Relaxed) / 1000).to_string(),
        );
        s.counters.insert("nRibEntries".to_owned(), rib_size as u64);
        s.counters
            .insert("nNeighbors".to_owned(), neighbor_count as u64);
        s.counters
            .insert("nPrefixEntries".to_owned(), pfx_table_size as u64);
        s
    }

    /// Atomic stores happen only after every field is accepted, so a
    /// failure leaves the protocol unchanged.
    ///
    /// Keys: `adv_sync_secs`, `pfx_sync_secs`, `router_dead_secs`.
    /// Values parse as `u64` in `1..=3600` — the one-hour cap prevents
    /// a `0` typo silently disabling the protocol.
    fn apply_config(&self, update: &ConfigUpdate) -> Result<usize, ConfigError> {
        let mut parsed: Vec<(&str, u64)> = Vec::with_capacity(update.fields.len());
        for (k, v) in &update.fields {
            let key = match k.as_str() {
                "adv_sync_secs" | "pfx_sync_secs" | "router_dead_secs" => k.as_str(),
                _ => return Err(ConfigError::UnknownKey(k.clone())),
            };
            let secs: u64 = v.parse().map_err(|_| ConfigError::BadValue {
                key: k.clone(),
                value: v.clone(),
                reason: "not a non-negative integer".to_owned(),
            })?;
            if !(1..=3600).contains(&secs) {
                return Err(ConfigError::BadValue {
                    key: k.clone(),
                    value: v.clone(),
                    reason: "must be in 1..=3600".to_owned(),
                });
            }
            parsed.push((key, secs));
        }
        for (k, secs) in &parsed {
            let ms = *secs * 1000;
            let atomic = match *k {
                "adv_sync_secs" => &self.adv_sync_interval_ms,
                "pfx_sync_secs" => &self.pfx_sync_interval_ms,
                "router_dead_secs" => &self.router_dead_interval_ms,
                _ => unreachable!(),
            };
            atomic.store(ms, Ordering::Relaxed);
        }
        Ok(parsed.len())
    }

    /// Spawns the fetcher and producer tasks if `with_io` provided
    /// InProcHandles; otherwise the task tree is empty. The returned
    /// `JoinHandle` resolves when `cancel` fires.
    fn start(&self, handle: RoutingHandle, cancel: CancellationToken) -> ndn_runtime::TaskHandle {
        let router = self.config.router.clone();

        // Install FIB entries for our served prefixes so peer fetches
        // and incoming Pfx Sync Interests arrive at the producer face.
        if let Some(face_id) = self.produce_face_id {
            let adv_prefix = self.sync.advertisement_data_prefix();
            handle.fib.add_nexthop(&adv_prefix, face_id, 0);
            let pfx_data_prefix = self.pfx_sync.prefix_data_prefix();
            handle.fib.add_nexthop(&pfx_data_prefix, face_id, 0);
            let pfx_sync_group = self.pfx_sync.sync_group_prefix();
            handle.fib.add_nexthop(&pfx_sync_group, face_id, 0);
            debug!(
                target: t::ROUTING_DV,
                adv = %adv_prefix,
                pfx_data = %pfx_data_prefix,
                pfx_sync = %pfx_sync_group,
                face = face_id.0,
                "FIB entries installed for DV-served prefixes",
            );
        }

        let fetch_handle = self.fetch_handle.lock().unwrap().take();
        let produce_handle = self.produce_handle.lock().unwrap().take();

        let sync = Arc::clone(&self.sync);
        let pfx_sync = Arc::clone(&self.pfx_sync);
        let rib = Arc::clone(&self.rib);
        let prefix_table = Arc::clone(&self.prefix_table);
        let fetch_queued = Arc::clone(&self.fetch_queued);
        let pfx_changed = Arc::clone(&self.pfx_changed);
        let notify_recompute = Arc::clone(&self.notify_recompute);
        let adv_changed = Arc::clone(&self.adv_changed);
        let network = self.config.network.clone();

        let engine_rib = Arc::clone(&handle.rib);
        let engine_fib = Arc::clone(&handle.fib);

        // Readvertise: prefixes registered locally (rib/register, per the
        // RIB's readvertise policy) are announced in our prefix table, and
        // withdrawn when the RIB withdraws them.
        let readvertised = Arc::new(ReadvertisedPrefixes::new());
        handle.rib.set_readvertise_destination(
            self.origin(),
            Arc::clone(&readvertised) as Arc<dyn ReadvertiseDestination>,
        );
        let readvertise_task = tokio::spawn(readvertise_loop(
            readvertised,
            Arc::clone(&self.prefix_table),
            Arc::clone(&self.pfx_sync),
            Arc::clone(&self.pfx_changed),
            cancel.child_token(),
        ));

        tokio::spawn(async move {
            info!(target: t::ROUTING_DV, router = %router, "ndn-dv starting");

            // One fetcher task fetches both adverts and prefixes
            // on a single Consumer. Fetches are serialised — one
            // NdnConnection can't correlate concurrent fetches without
            // PIT tokens (ndn-app limitation).
            let fetcher_task = fetch_handle.map(|h| {
                let cancel = cancel.child_token();
                let fetcher = Fetcher {
                    consumer: Consumer::from_handle(h),
                    sync: Arc::clone(&sync),
                    pfx_sync: Arc::clone(&pfx_sync),
                    rib: Arc::clone(&rib),
                    prefix_table: Arc::clone(&prefix_table),
                    notify_recompute: Arc::clone(&notify_recompute),
                    pfx_changed,
                    prefixes_turn: true,
                };
                tokio::spawn(fetcher.run(Arc::clone(&fetch_queued), cancel))
            });

            // One producer task serves Adv Data, Pfx Data, and
            // receives incoming Pfx Sync Interests (dispatch by name).
            let producer_task = produce_handle.map(|h| {
                let cancel = cancel.child_token();
                let sync = Arc::clone(&sync);
                let pfx_sync = Arc::clone(&pfx_sync);
                let prefix_table = Arc::clone(&prefix_table);
                tokio::spawn(producer_loop(
                    h,
                    sync,
                    pfx_sync,
                    prefix_table,
                    Arc::clone(&fetch_queued),
                    cancel,
                ))
            });

            // Recompute is always spawned — our advertisement and the
            // engine RIB follow the DV RIB regardless of whether
            // fetcher/producer are wired. Idles on `notify_recompute`
            // when nothing is changing.
            let recompute_task = {
                let cancel = cancel.child_token();
                let sync = Arc::clone(&sync);
                let pfx_sync = Arc::clone(&pfx_sync);
                let rib = Arc::clone(&rib);
                let prefix_table = Arc::clone(&prefix_table);
                let notify_recompute = Arc::clone(&notify_recompute);
                tokio::spawn(recompute_loop(
                    sync,
                    pfx_sync,
                    rib,
                    prefix_table,
                    engine_rib,
                    engine_fib,
                    network,
                    notify_recompute,
                    adv_changed,
                    fetch_queued,
                    cancel,
                ))
            };

            cancel.cancelled().await;
            if let Some(t) = fetcher_task {
                let _ = t.await;
            }
            if let Some(t) = producer_task {
                let _ = t.await;
            }
            let _ = recompute_task.await;
            let _ = readvertise_task.await;
            info!(target: t::ROUTING_DV, router = %router, "ndn-dv stopped");
        })
        .into()
    }
}

/// Build a Data response for an incoming Advertisement Data fetch,
/// or `None` if the requested name doesn't match our current
/// `(boot, seq)`. Only the current advertisement is served; older
/// versions are not retained (ndnd's `MemoryFifoDir` replay isn't
/// mirrored). The content is the advertisement published at that
/// seq ([`DvSync::publish`]), so a name's Data never changes.
/// Signing flows through [`DvSync::trust`].
///
/// ndnd's consumer expresses Interest at the segmented path
/// `/.../t=<boot>/v=<seq>/seg=0`; we reply with a single-segment
/// Data carrying `FinalBlockId=seg=0`. Content is the bare AdvEntry
/// sequence (no outer 0xC9 wrapper), matching
/// `AdvertisementEncoder::EncodeInto` in
/// `ndnd/dv/tlv/zz_generated.go:244`.
fn build_adv_data_response(sync: &DvSync, requested: &Name) -> Option<Bytes> {
    let (seq, content) = sync.published();
    let object_prefix = sync.advertisement_data_name(sync.boot(), seq);
    let expected = object_prefix.append_segment(0);
    if requested != &expected {
        return None;
    }
    sync.trust().sign(only_segment(expected, &content))
}

/// The one segment `name` (`…/seg=0`) of `content`. ndnd's `client.Produce`
/// always emits segments and its `client.Consume` takes nothing else. Never
/// fresh, so never answered from a cache to a consumer that asks for fresh
/// Data.
fn only_segment(name: Name, content: &[u8]) -> DataBuilder {
    DataBuilder::new(name, content)
        .freshness(Duration::ZERO)
        .final_block_id_typed_seg(0)
}

/// Snapshot-only: the served Data always carries the full current
/// state of `prefix_table` as a Reset+Adds PrefixOpList. Same
/// rdr_2024 segmentation and bare-content convention as Adv Data.
/// Returns `None` if the requested name doesn't match our current
/// `(boot, seq)` in the Pfx Sync group.
fn build_pfx_data_response(
    pfx_sync: &DvPfxSync,
    prefix_table: &PrefixTable,
    requested: &Name,
) -> Option<Bytes> {
    let boot = pfx_sync.boot();
    let seq = pfx_sync.current_seq();
    let object_prefix = pfx_sync.prefix_data_name(boot, seq);
    let expected = object_prefix.append_segment(0);
    if requested != &expected {
        return None;
    }
    let content = prefix_table.snap().encode_content();
    pfx_sync.trust().sign(only_segment(expected, &content))
}

/// How often a refused answer is asked for again at once: the genuine one
/// was lost to it, but answers forged one after the other must not have this
/// router flood its neighbour (as in [`crate::protocols::nlsr`]).
const PROMPT_RETRIES: u32 = 3;

/// Fetches what the routers announce, and applies what is theirs.
struct Fetcher {
    consumer: Consumer,
    sync: Arc<DvSync>,
    pfx_sync: Arc<DvPfxSync>,
    rib: Arc<DvRib>,
    prefix_table: Arc<PrefixTable>,
    notify_recompute: Arc<tokio::sync::Notify>,
    pfx_changed: Arc<AtomicBool>,
    /// Whether the last turn was Prefix Data's, not an advertisement's.
    prefixes_turn: bool,
}

impl Fetcher {
    /// Fetches what is queued, whenever `queued` says there may be more, on a
    /// single Consumer. Fetches are serialised because one `NdnConnection`
    /// can't correlate concurrent Interests without PIT tokens
    /// (`consumer.rs:188`); ndn-dv's throughput is modest enough.
    async fn run(mut self, queued: Arc<tokio::sync::Notify>, cancel: CancellationToken) {
        let fetching = async {
            loop {
                while self.fetch_next().await {}
                queued.notified().await;
            }
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            () = fetching => {}
        }
    }

    /// Do the fetch whose turn it is; `false`: there is none. Advertisements
    /// and Prefix Data take turns: a neighbour that never answers holds up
    /// nobody's prefixes.
    async fn fetch_next(&mut self) -> bool {
        for _ in 0..2 {
            self.prefixes_turn = !self.prefixes_turn;
            let fetched = if self.prefixes_turn {
                self.next_prefix_data().await
            } else {
                self.next_advertisement().await
            };
            if fetched {
                return true;
            }
        }
        false
    }

    async fn next_advertisement(&mut self) -> bool {
        let Some(neighbor) = self.sync.next_fetch() else {
            return false;
        };
        // Its newest advertisement, unless already applied.
        if let Some(adv) = self.sync.start_fetch(&neighbor)
            && let Err(why) = self.advertisement(&adv).await
        {
            warn!(
                target: t::ROUTING_DV,
                peer = %adv.name, boot = adv.boot, seq = adv.seq, %why,
                "no advertisement of the neighbour's to be had (retried on its next Sync Interest)",
            );
        }
        true
    }

    /// A router no route leads to waits for one.
    async fn next_prefix_data(&mut self) -> bool {
        let reachable = |router: &Name| self.rib.best_route(router).is_some();
        let Some(router) = self.pfx_sync.next_fetch(reachable) else {
            return false;
        };
        // A state it is said to be at, unless already applied.
        if let Some(adv) = self.pfx_sync.start_fetch(&router)
            && let Err(why) = self.prefix_data(&adv).await
        {
            debug!(
                target: t::ROUTING_DV,
                peer = %adv.name, boot = adv.boot, seq = adv.seq, %why,
                "no such Prefix Data of the router's to be had (retried on the next Pfx Sync Interest or new route)",
            );
            self.pfx_sync.queue_untried(&router);
        }
        true
    }

    /// `name`'s only segment, if `router` signed it. What a cache holds may
    /// be a forgery that outlasts every retry, so it is not asked.
    async fn fetch(
        &mut self,
        name: Name,
        router: &Name,
        trust: DvTrustHandle,
    ) -> Result<Data, String> {
        let name = name.append_segment(0);
        let mut retries = PROMPT_RETRIES;
        loop {
            let interest = InterestBuilder::new(name.clone())
                .lifetime(DEFAULT_INTEREST_LIFETIME)
                .must_be_fresh();
            let data = self
                .consumer
                .fetch_with(interest)
                .await
                .map_err(|e| e.to_string())?;
            match trust.check(&data, router) {
                Ok(()) => return Ok(data),
                Err(why) if retries == 0 => return Err(why),
                Err(_) => retries -= 1,
            }
        }
    }

    async fn advertisement(&mut self, adv: &NeighborAdvance) -> Result<(), String> {
        let name = DvSync::peer_advertisement_data_name(&adv.name, adv.boot, adv.seq);
        let trust = Arc::clone(self.sync.trust());
        let data = self.fetch(name, &adv.name, trust).await?;
        let content = data.content().cloned().unwrap_or_default();
        let advertisement = Advertisement::decode_content(&content)
            .map_err(|e| format!("its content is no advertisement: {e}"))?;
        let changes = self.rib.apply_advertisement(&adv.name, &advertisement);
        self.sync.mark_fetched(adv);
        // Given up meanwhile: nothing would take its routes away again.
        if self.sync.neighbor_face(&adv.name).is_none() {
            self.sync.forget_neighbor(&adv.name);
            self.rib.remove_neighbor(&adv.name);
            return Err("it is a neighbour no longer".to_owned());
        }
        // Any cost may have moved, not only a best route: our
        // advertisement carries second-best costs and the FIB
        // every path.
        self.notify_recompute.notify_one();
        debug!(
            target: t::ROUTING_DV,
            peer = %adv.name, changes = changes.len(),
            "Adv Data applied to RIB",
        );
        Ok(())
    }

    async fn prefix_data(&mut self, adv: &NeighborAdvance) -> Result<(), String> {
        let network = self.pfx_sync.network();
        let name = DvPfxSync::peer_prefix_data_name(network, &adv.name, adv.boot, adv.seq);
        let trust = Arc::clone(self.pfx_sync.trust());
        let data = self.fetch(name, &adv.name, trust).await?;
        let ops = own_prefixes(&data, &adv.name)?;
        let changes = self.prefix_table.apply_op_list(&ops);
        self.pfx_sync.mark_fetched(adv);
        // The state is newer than what the neighbours heard of us.
        self.pfx_changed.store(true, Ordering::Release);
        if !changes.is_empty() {
            self.notify_recompute.notify_one();
        }
        debug!(
            target: t::ROUTING_DV,
            peer = %adv.name, changes = changes.len(),
            "Pfx Data applied to PrefixTable",
        );
        Ok(())
    }
}

/// The operations of `router`'s Prefix Data, on its own prefixes: it changes
/// no other's. The reference applies them to whatever router they name.
fn own_prefixes(data: &Data, router: &Name) -> Result<PrefixOpList, String> {
    let content = data.content().cloned().unwrap_or_default();
    let ops = PrefixOpList::decode_content(&content)
        .map_err(|e| format!("its content is no PrefixOpList: {e}"))?;
    if ops.exit_router != *router {
        return Err(format!("it changes the prefixes of {}", ops.exit_router));
    }
    Ok(ops)
}

/// Apply via [`apply_plan`].
#[derive(Debug, Default, PartialEq, Eq)]
struct FibPlan {
    adds: Vec<(Name, NextHop)>,
    removes: Vec<(Name, FaceId)>,
    /// Caller invokes `rib.apply_to_fib` on each so the FIB picks
    /// up the change.
    affected: HashSet<Name>,
}

/// Returns the plan and the new snapshot the caller stores as the
/// next call's `prev`.
fn compute_diff_plan(
    prev: &HashMap<Name, Vec<NextHop>>,
    new_updates: Vec<FibUpdate>,
) -> (FibPlan, HashMap<Name, Vec<NextHop>>) {
    let new_state: HashMap<Name, Vec<NextHop>> = new_updates
        .into_iter()
        .map(|u| (u.prefix, u.next_hops))
        .collect();
    let mut plan = FibPlan::default();

    for (prefix, hops) in prev {
        if !new_state.contains_key(prefix) {
            for hop in hops {
                plan.removes.push((prefix.clone(), hop.face));
            }
            plan.affected.insert(prefix.clone());
        }
    }
    for (prefix, new_hops) in &new_state {
        let prev_hops = prev.get(prefix);
        let mut delta = false;
        for hop in new_hops {
            let was_installed = prev_hops
                .map(|p| p.iter().any(|h| h.face == hop.face && h.cost == hop.cost))
                .unwrap_or(false);
            if !was_installed {
                plan.adds.push((prefix.clone(), *hop));
                delta = true;
            }
        }
        if let Some(prev_hops) = prev_hops {
            for prev_hop in prev_hops {
                if !new_hops.iter().any(|h| h.face == prev_hop.face) {
                    plan.removes.push((prefix.clone(), prev_hop.face));
                    delta = true;
                }
            }
        } else if !new_hops.is_empty() {
            delta = true;
        }
        if delta {
            plan.affected.insert(prefix.clone());
        }
    }
    (plan, new_state)
}

fn apply_plan(plan: &FibPlan, rib: &ndn_engine::Rib, fib: &ndn_engine::Fib) {
    for (prefix, hop) in &plan.adds {
        rib.add(
            prefix,
            RibRoute {
                face_id: hop.face,
                origin: origin::DVR,
                cost: hop.cost,
                flags: route_flags::CHILD_INHERIT,
                expires_at: None,
            },
        );
    }
    for (prefix, face) in &plan.removes {
        rib.remove(prefix, *face, origin::DVR);
    }
    for prefix in &plan.affected {
        rib.apply_to_fib(prefix, fib);
    }
}

/// Debounces change notifications, then brings what derives from the DV
/// RIB up to date: publishes our advertisement if it changed
/// ([`DvSync::publish`] advances the seq; `adv_changed` has the next tick
/// announce it to every neighbour), and recomputes routes via
/// [`compute_fib_updates`], diffs them against in-task state and applies
/// the deltas to the engine RIB. New routes queue again the Prefix Data
/// fetches not yet applied: a fetch that raced its router's route (it
/// failed for want of one) is retried once the route exists.
#[allow(clippy::too_many_arguments)]
async fn recompute_loop(
    sync: Arc<DvSync>,
    pfx_sync: Arc<DvPfxSync>,
    rib: Arc<DvRib>,
    prefix_table: Arc<PrefixTable>,
    engine_rib: Arc<ndn_engine::Rib>,
    engine_fib: Arc<ndn_engine::Fib>,
    network: Name,
    notify_recompute: Arc<tokio::sync::Notify>,
    adv_changed: Arc<AtomicBool>,
    fetch_queued: Arc<tokio::sync::Notify>,
    cancel: CancellationToken,
) {
    let mut installed: HashMap<Name, Vec<NextHop>> = HashMap::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = notify_recompute.notified() => {
                // Coalesce notify bursts (one advertisement applies
                // many entries; recompute once per burst).
                tokio::time::sleep(Duration::from_millis(50)).await;

                if let Some(seq) = sync.publish(&rib.produce_advertisement()) {
                    adv_changed.store(true, Ordering::Release);
                    debug!(target: t::ROUTING_DV, adv_seq = seq, "advertisement changed");
                }
                pfx_sync.forget_unless(|router| rib.best_route(router).is_some());

                let updates = compute_fib_updates(
                    &rib,
                    &prefix_table,
                    &network,
                    |neighbor| sync.neighbor_face(neighbor).map(|(face, _is_active)| face),
                );
                let (plan, new_installed) = compute_diff_plan(&installed, updates);
                if plan.adds.is_empty() && plan.removes.is_empty() {
                    trace!(target: t::ROUTING_DV, "FIB recompute produced no deltas");
                    continue;
                }
                debug!(
                    target: t::ROUTING_DV,
                    adds = plan.adds.len(),
                    removes = plan.removes.len(),
                    affected = plan.affected.len(),
                    "applying route diff to engine RIB",
                );
                apply_plan(&plan, &engine_rib, &engine_fib);
                installed = new_installed;
                if !plan.adds.is_empty() {
                    pfx_sync.queue_unfetched();
                    fetch_queued.notify_one();
                }
            }
        }
    }
}

/// Serves five kinds of Interest delivered to our InProcFace via
/// the engine's FIB:
///
/// 1. Adv Data fetch → respond with the published advertisement.
/// 2. Pfx Data fetch → respond from `PrefixTable`'s snap.
/// 3. Pfx Sync Interest → note what the peer's state vector says and
///    enqueue the routers it is ahead of us on for the fetcher; no Data
///    response. Once such a router's Prefix Data is applied its state is
///    relayed: `pfx_changed` has the next tick send our Pfx Sync, carrying
///    it, to every neighbour (Pfx Sync Interests travel one hop).
/// 4. Certificate fetch → respond with the one asked for
///    ([`DvTrust::serving`](crate::protocols::dv::signing::DvTrust::serving)).
/// 5. Anything else → Nack so the requester fails fast.
async fn producer_loop(
    handle: InProcHandle,
    sync: Arc<DvSync>,
    pfx_sync: Arc<DvPfxSync>,
    prefix_table: Arc<PrefixTable>,
    fetch_queued: Arc<tokio::sync::Notify>,
    cancel: CancellationToken,
) {
    // Producer's prefix is metadata only — the producer answers
    // any DV-namespace Interest routed to its face. We use the
    // network root as a stable label.
    let prefix = pfx_sync.network().clone();
    let producer = Producer::from_handle(handle, prefix);
    let pfx_sync_group = pfx_sync.sync_group_prefix();
    let serve_fut = producer.serve(move |interest, responder| {
        let sync = Arc::clone(&sync);
        let pfx_sync = Arc::clone(&pfx_sync);
        let prefix_table = Arc::clone(&prefix_table);
        let fetch_queued = Arc::clone(&fetch_queued);
        let pfx_sync_group = pfx_sync_group.clone();
        async move {
            if let Some(data) = build_adv_data_response(&sync, &interest.name) {
                let _ = responder.respond_bytes(data).await;
                trace!(target: t::ROUTING_DV, requested = %interest.name, "served Adv Data");
                return;
            }
            if let Some(data) = build_pfx_data_response(&pfx_sync, &prefix_table, &interest.name) {
                let _ = responder.respond_bytes(data).await;
                trace!(target: t::ROUTING_DV, requested = %interest.name, "served Pfx Data");
                return;
            }
            // A Pfx Sync Interest carries the sync group prefix plus
            // a `ParametersSha256DigestComponent` appended by the
            // InterestBuilder; `has_prefix` strips that off naturally.
            if interest.name.has_prefix(&pfx_sync_group) {
                if let Some(app_param) = interest.app_parameters() {
                    match pfx_sync.process_sync_app_param(app_param) {
                        // Fetch every router said to be ahead of what is
                        // applied: news, and earlier failed fetches.
                        Ok(()) => {
                            pfx_sync.queue_unfetched();
                            fetch_queued.notify_one();
                        }
                        Err(e) => debug!(
                            target: t::ROUTING_DV,
                            err = %e,
                            "Pfx Sync Interest not taken",
                        ),
                    }
                }
                // Sync Interests have no reply; drop responder.
                drop(responder);
                return;
            }
            if let Some(certificate) = sync.trust().certificate(&interest) {
                let _ = responder.respond_bytes(certificate).await;
                trace!(target: t::ROUTING_DV, requested = %interest.name, "served a certificate");
                return;
            }
            let _ = responder.nack(ndn_packet::NackReason::NoRoute).await;
            trace!(
                target: t::ROUTING_DV,
                requested = %interest.name,
                "fetch nacked — name does not match any DV-served prefix",
            );
        }
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {},
        _ = serve_fut => {},
    }
}

/// The cost a readvertised prefix is announced with: the app is local, so
/// reaching it costs nothing beyond the path to this router.
const READVERTISE_COST: u32 = 0;

/// Keeps the prefix table's local announcements equal to the RIB's
/// readvertised set: announces each prefix the RIB readvertises, withdraws
/// each it stopped readvertising. A change advances the Pfx Sync sequence
/// (peers fetch the new snapshot) and has the next tick emit Pfx Sync.
async fn readvertise_loop(
    readvertised: Arc<ReadvertisedPrefixes>,
    prefix_table: Arc<PrefixTable>,
    pfx_sync: Arc<DvPfxSync>,
    pfx_changed: Arc<AtomicBool>,
    cancel: CancellationToken,
) {
    // Only what this loop announced is withdrawn by it.
    let mut announced = BTreeSet::new();
    loop {
        if reconcile_readvertised(&readvertised.snapshot(), &mut announced, &prefix_table) {
            let seq = pfx_sync.advance_seq();
            pfx_changed.store(true, Ordering::Release);
            debug!(
                target: t::ROUTING_DV,
                prefixes = announced.len(), pfx_seq = seq,
                "readvertised prefixes announced",
            );
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = readvertised.changed() => {}
        }
    }
}

/// Bring `prefix_table`'s local announcements made by readvertise
/// (`announced`) to `wanted`. `true` if the table changed.
fn reconcile_readvertised(
    wanted: &[Name],
    announced: &mut BTreeSet<Name>,
    prefix_table: &PrefixTable,
) -> bool {
    let mut changed = false;
    announced.retain(|prefix| {
        let keep = wanted.contains(prefix);
        if !keep {
            changed |= prefix_table.withdraw_local(prefix).is_some();
        }
        keep
    });
    for prefix in wanted {
        if announced.insert(prefix.clone()) {
            changed |= prefix_table
                .announce_local(prefix.clone(), READVERTISE_COST)
                .is_some();
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Mutex as StdMutex;

    use ndn_discovery::neighbor::{NeighborEntry, NeighborState, NeighborTable};
    use ndn_discovery::{MacAddr, NeighborTableView, NeighborUpdate};
    use ndn_transport::Face;

    use super::*;
    use crate::protocols::dv::signing::DvTrust;

    fn name(s: &str) -> Name {
        Name::from_str(s).expect("valid name")
    }

    /// Readvertise owns only what it announced: a prefix the RIB stops
    /// readvertising is withdrawn, one announced by another source is not.
    #[test]
    fn reconcile_readvertised_withdraws_only_its_own_announcements() {
        let table = PrefixTable::new(name("/r1"));
        table.announce_local(name("/configured"), 5);
        let mut announced = BTreeSet::new();

        assert!(reconcile_readvertised(
            &[name("/app/a"), name("/app/b")],
            &mut announced,
            &table
        ));
        assert!(!reconcile_readvertised(
            &[name("/app/a"), name("/app/b")],
            &mut announced,
            &table
        ));
        assert!(reconcile_readvertised(
            &[name("/app/b")],
            &mut announced,
            &table
        ));
        assert_eq!(
            table.prefixes_for_router(&name("/r1")),
            vec![(name("/app/b"), READVERTISE_COST), (name("/configured"), 5)]
        );
    }

    /// Captures every `send_on` call so tests can assert what
    /// packets went where. Mirrors the TrackCtx pattern from
    /// ndn-discovery's probe tests.
    struct TrackCtx {
        neighbors: Arc<NeighborTable>,
        sent: StdMutex<Vec<(FaceId, Bytes)>>,
        fib_adds: StdMutex<Vec<(Name, FaceId, u32, ProtocolId)>>,
        fib_removes: StdMutex<Vec<(Name, FaceId, ProtocolId)>>,
        now: Instant,
    }

    impl TrackCtx {
        fn new() -> Self {
            Self {
                neighbors: NeighborTable::new(),
                sent: StdMutex::new(Vec::new()),
                fib_adds: StdMutex::new(Vec::new()),
                fib_removes: StdMutex::new(Vec::new()),
                now: Instant::now(),
            }
        }
        fn add_neighbor(&self, name: Name, face_id: FaceId) {
            let mut entry = NeighborEntry::new(name.clone());
            entry.state = NeighborState::Established {
                last_seen: self.now,
            };
            entry
                .faces
                .push((face_id, MacAddr::new([0; 6]), String::new()));
            self.neighbors.apply(NeighborUpdate::Upsert(entry));
        }
        fn sent(&self) -> Vec<(FaceId, Bytes)> {
            self.sent.lock().unwrap().clone()
        }
        fn fib_adds(&self) -> Vec<(Name, FaceId, u32, ProtocolId)> {
            self.fib_adds.lock().unwrap().clone()
        }
        fn fib_removes(&self) -> Vec<(Name, FaceId, ProtocolId)> {
            self.fib_removes.lock().unwrap().clone()
        }
    }

    impl ndn_discovery::FaceLifecycleContext for TrackCtx {
        fn alloc_face_id(&self) -> FaceId {
            FaceId(0)
        }
        fn add_face(&self, _: Arc<Face>) -> FaceId {
            FaceId(0)
        }
        fn remove_face(&self, _: FaceId) {}
    }
    impl ndn_discovery::RoutingTableContext for TrackCtx {
        fn add_fib_entry(&self, prefix: &Name, face: FaceId, cost: u32, owner: ProtocolId) {
            self.fib_adds
                .lock()
                .unwrap()
                .push((prefix.clone(), face, cost, owner));
        }
        fn remove_fib_entry(&self, prefix: &Name, face: FaceId, owner: ProtocolId) {
            self.fib_removes
                .lock()
                .unwrap()
                .push((prefix.clone(), face, owner));
        }
        fn remove_fib_entries_by_owner(&self, _: ProtocolId) {}
    }
    impl ndn_discovery::NeighborContext for TrackCtx {
        fn neighbors(&self) -> Arc<dyn NeighborTableView> {
            self.neighbors.clone()
        }
        fn update_neighbor(&self, u: NeighborUpdate) {
            self.neighbors.apply(u);
        }
    }
    impl DiscoveryContext for TrackCtx {
        fn send_on(&self, face_id: FaceId, pkt: Bytes) {
            self.sent.lock().unwrap().push((face_id, pkt));
        }
        fn now(&self) -> Instant {
            self.now
        }
    }

    #[test]
    fn config_defaults_match_ndnd() {
        let cfg = DvConfig::new(name("/ndn"), name("/r"), 100);
        assert_eq!(cfg.adv_sync_interval, Duration::from_secs(30));
        assert_eq!(cfg.pfx_sync_interval, Duration::from_secs(30));
        assert_eq!(cfg.router_dead_interval, Duration::from_secs(60));
    }

    #[test]
    fn new_constructs_owned_state() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        assert_eq!(proto.config().router, name("/r1"));
        assert_eq!(proto.sync().router_name(), &name("/r1"));
        assert_eq!(proto.rib().self_name(), &name("/r1"));
        assert_eq!(proto.prefix_table().self_router(), &name("/r1"));
    }

    #[test]
    fn origin_is_dvr() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r"), 100));
        assert_eq!(
            proto.origin(),
            ndn_mgmt_wire::control_parameters::origin::DVR
        );
    }

    /// `apply_config` accepts the three runtime-mutable keys,
    /// updates atomics atomically, and rejects unknown / out-of-range
    /// input without partial application.
    #[test]
    fn apply_config_round_trips_via_atomics() {
        use ndn_engine::{ConfigError, ConfigUpdate, RoutingProtocol};
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 1));
        let update = ConfigUpdate::parse("adv_sync_secs=12&pfx_sync_secs=20&router_dead_secs=90")
            .expect("syntactically valid");
        let n = proto.apply_config(&update).expect("valid triple");
        assert_eq!(n, 3);
        let s = proto.status();
        assert_eq!(
            s.fields.get("adv_sync_secs").map(String::as_str),
            Some("12")
        );
        assert_eq!(
            s.fields.get("pfx_sync_secs").map(String::as_str),
            Some("20")
        );
        assert_eq!(
            s.fields.get("router_dead_secs").map(String::as_str),
            Some("90"),
        );

        // Unknown key → reject, leaves atomics alone.
        let bad = ConfigUpdate::parse("adv_sync_secs=5&hello=1").unwrap();
        let err = proto.apply_config(&bad).unwrap_err();
        assert!(matches!(err, ConfigError::UnknownKey(ref k) if k == "hello"));
        assert_eq!(
            proto
                .status()
                .fields
                .get("adv_sync_secs")
                .map(String::as_str),
            Some("12"),
            "atomics rolled back on validation failure",
        );

        // Out-of-range → reject.
        let oob = ConfigUpdate::parse("adv_sync_secs=0").unwrap();
        let err = proto.apply_config(&oob).unwrap_err();
        assert!(
            matches!(err, ConfigError::BadValue { ref reason, .. } if reason.contains("1..=3600")),
            "got: {err:?}",
        );
    }

    /// `status()` reports the keys ndnd's `dv status` exposes so
    /// operators can inspect DV state via the `dvr-status` mgmt verb.
    #[test]
    fn status_lists_ndnd_style_keys() {
        use ndn_engine::RoutingProtocol;
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 1234));
        let s = proto.status();
        assert_eq!(s.origin, ndn_mgmt_wire::control_parameters::origin::DVR);
        assert_eq!(
            s.network.as_ref().map(|n| n.to_string()).as_deref(),
            Some("/ndn")
        );
        assert_eq!(
            s.router.as_ref().map(|n| n.to_string()).as_deref(),
            Some("/r1")
        );
        assert_eq!(s.fields.get("boot").map(String::as_str), Some("1234"));
        assert_eq!(s.fields.get("trust").map(String::as_str), Some("insecure"));
        for k in &["nRibEntries", "nNeighbors", "nPrefixEntries"] {
            assert!(s.counters.contains_key(*k), "missing counter `{k}`");
        }
    }

    #[test]
    fn protocol_id_is_ndn_dv() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r"), 100));
        assert_eq!(proto.protocol_id(), DV_PROTOCOL_ID);
    }

    #[test]
    fn claimed_prefixes_include_active_and_passive_sync() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r"), 100));
        let claimed = proto.claimed_prefixes();
        assert_eq!(claimed.len(), 2);
        // Active = /localhop/ndn/32=DV/32=ADS/32=ACT
        assert_eq!(claimed[0].components()[4].value.as_ref(), b"ACT");
        // Passive = /localhop/ndn/32=DV/32=ADS/32=PSV
        assert_eq!(claimed[1].components()[4].value.as_ref(), b"PSV");
    }

    #[test]
    fn on_inbound_ignores_non_sync_interest() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r"), 100));
        let ctx = TrackCtx::new();
        // Random Interest — should pass through (return false).
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_nested(ndn_packet::tlv_type::INTEREST, |w| {
            w.write_nested(ndn_packet::tlv_type::NAME, |w| {
                w.write_tlv(0x08, b"not-sync");
            });
            w.write_tlv(ndn_packet::tlv_type::NONCE, &[0, 0, 0, 1]);
        });
        let raw = w.finish();
        let consumed = proto.on_inbound(&raw, FaceId(7), &InboundMeta::none(), &ctx);
        assert!(!consumed);
    }

    #[test]
    fn on_inbound_consumes_active_sync_and_records_advance() {
        // /r2 emits an active Sync Interest; /r1 (proto) receives it on
        // face 7. /r1 should consume it, advance its tracked seq for /r2,
        // and bind /r2 → face 7 in DvSync.
        let proto_r1 = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer_r2 = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        peer_r2.publish_next();
        let wire = peer_r2.build_sync_interest(SyncKind::Active).unwrap();
        let ctx = TrackCtx::new();
        let consumed = proto_r1.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);
        assert!(consumed);
        assert_eq!(proto_r1.sync().neighbor_seq(&name("/r2")), Some((200, 1)));
        assert_eq!(
            proto_r1.sync().neighbor_face(&name("/r2")),
            Some((FaceId(7), true)),
        );
    }

    /// Stage 6h — on the first sync from a new peer, `on_inbound`
    /// must install a per-peer bootstrap FIB entry so the follow-up
    /// `consumer.fetch(/localhop/<peer>/DV/ADV/...)` can route.
    /// Without this, the witness in `tests/dv_integration.rs`
    /// regressed — see commit message for that file.
    #[test]
    fn on_inbound_installs_bootstrap_fib_on_first_face_binding() {
        let proto_r1 = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer_r2 = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        peer_r2.publish_next();
        let wire = peer_r2.build_sync_interest(SyncKind::Active).unwrap();
        let ctx = TrackCtx::new();
        proto_r1.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);
        let adds = ctx.fib_adds();
        let expected_prefix =
            crate::protocols::dv::sync::DvSync::peer_advertisement_data_prefix(&name("/r2"));
        assert_eq!(
            adds,
            vec![(expected_prefix, FaceId(7), 0, DV_PROTOCOL_ID)],
            "first-contact must install one per-peer bootstrap FIB entry",
        );
        assert!(ctx.fib_removes().is_empty(), "no removes on first binding",);
    }

    /// Stage 6h — when a peer's face binding flips (e.g. multi-homed
    /// neighbour that becomes reachable on a different face), the
    /// old bootstrap entry must be removed before the new one is
    /// installed so the FIB doesn't accumulate stale nexthops.
    #[test]
    fn on_inbound_rebinds_bootstrap_fib_when_face_changes() {
        let proto_r1 = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer_r2 = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        peer_r2.publish_next();
        let wire1 = peer_r2.build_sync_interest(SyncKind::Active).unwrap();
        peer_r2.publish_next();
        let wire2 = peer_r2.build_sync_interest(SyncKind::Active).unwrap();
        let ctx = TrackCtx::new();
        proto_r1.on_inbound(&wire1, FaceId(7), &InboundMeta::none(), &ctx);
        proto_r1.on_inbound(&wire2, FaceId(9), &InboundMeta::none(), &ctx);
        let prefix =
            crate::protocols::dv::sync::DvSync::peer_advertisement_data_prefix(&name("/r2"));
        assert_eq!(
            ctx.fib_removes(),
            vec![(prefix.clone(), FaceId(7), DV_PROTOCOL_ID)],
            "rebind must remove old nexthop",
        );
        assert_eq!(
            ctx.fib_adds(),
            vec![
                (prefix.clone(), FaceId(7), 0, DV_PROTOCOL_ID),
                (prefix, FaceId(9), 0, DV_PROTOCOL_ID),
            ],
            "rebind must add new nexthop",
        );
    }

    /// Routes through a neighbour follow its face binding: a binding that
    /// moves has the recompute task run, one that stays does not.
    #[test]
    fn on_inbound_face_change_triggers_recompute() {
        use futures::FutureExt;
        let proto_r1 = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer_r2 = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        let wire = peer_r2.build_sync_interest(SyncKind::Active).unwrap();
        let ctx = TrackCtx::new();
        let recompute_due = || {
            proto_r1
                .notify_recompute
                .notified()
                .now_or_never()
                .is_some()
        };

        proto_r1.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);
        assert!(recompute_due(), "first binding");
        proto_r1.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);
        assert!(!recompute_due(), "same face");
        peer_r2.publish_next();
        let wire = peer_r2.build_sync_interest(SyncKind::Active).unwrap();
        proto_r1.on_inbound(&wire, FaceId(9), &InboundMeta::none(), &ctx);
        assert!(recompute_due(), "moved to face 9");
    }

    #[test]
    fn on_inbound_passive_sync_tracks_face_for_emission() {
        // Receiving a passive sync from /r2 on face 9 should add face 9
        // to the passive-faces set so the next on_tick fans a passive
        // sync back to face 9.
        let proto_r1 = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer_r2 = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        peer_r2.publish_next();
        let wire = peer_r2.build_sync_interest(SyncKind::Passive).unwrap();
        let ctx = TrackCtx::new();
        proto_r1.on_inbound(&wire, FaceId(9), &InboundMeta::none(), &ctx);
        assert!(
            proto_r1
                .passive_faces
                .read()
                .unwrap()
                .contains_key(&FaceId(9)),
            "passive face must be recorded for future emission",
        );
    }

    /// A Sync Interest DV refuses goes no further, and changes nothing: no
    /// passive sync goes back, no route is made and nothing is fetched.
    #[test]
    fn on_inbound_a_refused_sync_leaves_no_trace() {
        let key = |id: &str| {
            let name = name(&format!("/ndn/{id}/32=DV/KEY/k"));
            Arc::new(ndn_security::Ed25519Signer::from_seed(&[7; 32], name))
        };
        let trust = DvTrust::verified(key("r1"), [], None);
        let config = DvConfig::new(name("/ndn"), name("/ndn/r1"), 100);
        let proto = DvProtocol::build(config, None, None, None, trust.into());
        let peer = DvSync::with_trust(
            name("/ndn"),
            name("/ndn/r2"),
            200,
            DvTrust::insecure(Some(key("r2"))).into(),
        );
        let ctx = TrackCtx::new();
        let wire = peer.build_sync_interest(SyncKind::Passive).unwrap();
        assert!(proto.on_inbound(&wire, FaceId(9), &InboundMeta::none(), &ctx));
        proto.on_tick(ctx.now, &ctx);
        assert_eq!(ctx.sent(), []);
        assert_eq!(ctx.fib_adds(), []);
        assert_eq!(proto.sync().next_fetch(), None);
    }

    /// What r1 fetches of `/ndn/r2`, over the face returned.
    fn fetcher() -> (ndn_face::local::InProcFace, Fetcher) {
        use ndn_security::Signer as _;
        let own = ndn_security::Ed25519Signer::from_seed(&[1; 32], name("/ndn/r1/32=DV/KEY/k"));
        let trusted = [2, 3, 4].map(|id| crate::protocols::dv::signing::TrustedKey {
            name: router_key(id).key_name().clone(),
            public_key: router_key(id).public_key().unwrap(),
        });
        let trust: DvTrustHandle = DvTrust::verified(Arc::new(own), trusted, None).into();
        let config = DvConfig::new(name("/ndn"), name("/ndn/r1"), 100);
        let proto = DvProtocol::build(config, None, None, None, trust);
        let (face, handle) = ndn_face::local::InProcFace::new(FaceId(1), 64);
        let fetcher = Fetcher {
            consumer: Consumer::from_handle(handle),
            sync: Arc::clone(&proto.sync),
            pfx_sync: Arc::clone(&proto.pfx_sync),
            rib: Arc::clone(&proto.rib),
            prefix_table: Arc::clone(&proto.prefix_table),
            notify_recompute: Arc::clone(&proto.notify_recompute),
            pfx_changed: Arc::clone(&proto.pfx_changed),
            prefixes_turn: true,
        };
        (face, fetcher)
    }

    /// The DV key of router `/ndn/r<id>`.
    fn router_key(id: u8) -> ndn_security::Ed25519Signer {
        let key = name(&format!("/ndn/r{id}/32=DV/KEY/k"));
        ndn_security::Ed25519Signer::from_seed(&[id; 32], key)
    }

    /// Router `/ndn/r<id>`'s Prefix Sync, started at 5.
    fn pfx_sync_of(id: u8) -> DvPfxSync {
        let trust = DvTrust::insecure(Some(Arc::new(router_key(id))));
        let router = name(&format!("/ndn/r{id}"));
        DvPfxSync::with_trust(name("/ndn"), router, 5, trust.into())
    }

    /// Whether `fetcher` takes the Prefix Data of `/ndn/r4`, which answers at
    /// once while nobody else does, within `turns` fetches that time out,
    /// `hear` being heard every 4 s.
    async fn r4s_prefixes_arrive(
        (face, fetcher): (ndn_face::local::InProcFace, Fetcher),
        turns: u32,
        mut hear: impl FnMut(&Fetcher),
    ) -> bool {
        use crate::protocols::dv::tlv::AdvEntry;
        use ndn_security::SignWith as _;
        use ndn_transport::Transport as _;
        let route = |id| AdvEntry {
            destination: name(&format!("/ndn/r{id}")),
            next_hop: name("/ndn/r9"),
            cost: 1,
            other_cost: u64::from(crate::protocols::dv::rib::INFINITY),
        };
        let entries = [2, 3, 4].map(route).into();
        fetcher
            .rib
            .apply_advertisement(&name("/ndn/r9"), &Advertisement { entries });
        let (sync, pfx_sync) = (Arc::clone(&fetcher.sync), Arc::clone(&fetcher.pfx_sync));
        let ears = Fetcher {
            consumer: Consumer::from_handle(ndn_face::local::InProcFace::new(FaceId(2), 1).1),
            sync,
            pfx_sync: Arc::clone(&pfx_sync),
            rib: Arc::clone(&fetcher.rib),
            prefix_table: Arc::clone(&fetcher.prefix_table),
            notify_recompute: Arc::clone(&fetcher.notify_recompute),
            pfx_changed: Arc::clone(&fetcher.pfx_changed),
            prefixes_turn: true,
        };
        let queued = Arc::new(tokio::sync::Notify::new());
        let hearing = async {
            loop {
                hear(&ears);
                pfx_sync.queue_unfetched();
                queued.notify_one();
                tokio::time::sleep(Duration::from_secs(4)).await;
            }
        };
        let answering = async {
            let theirs = DvPfxSync::peer_prefix_data_prefix(&name("/ndn"), &name("/ndn/r4"));
            loop {
                let asked = Interest::decode(face.recv_bytes().await.unwrap()).unwrap();
                if asked.name.has_prefix(&theirs) {
                    let ops = PrefixTable::new(name("/ndn/r4")).snap().encode_content();
                    let data = only_segment((*asked.name).clone(), &ops)
                        .sign_with_sync(&router_key(4))
                        .unwrap();
                    face.send_bytes(data).await.unwrap();
                }
            }
        };
        let limit = (DEFAULT_INTEREST_LIFETIME + Duration::from_secs(1)) * turns;
        tokio::select! {
            () = fetcher.run(Arc::clone(&queued), CancellationToken::new()) => {}
            () = hearing => {}
            () = answering => {}
            () = tokio::time::sleep(limit) => {}
        }
        ears.pfx_sync.neighbor_seq(&name("/ndn/r4")).is_some()
    }

    /// r2 is away. A stranger who recorded a Sync Interest of its sends it
    /// over and over and answers nothing: the others' prefixes are fetched
    /// meanwhile.
    #[tokio::test(start_paused = true)]
    async fn a_neighbour_that_never_answers_holds_up_no_prefixes() {
        let trust = DvTrust::insecure(Some(Arc::new(router_key(2))));
        let recorded = DvSync::with_trust(name("/ndn"), name("/ndn/r2"), 5, trust.into())
            .build_sync_interest(SyncKind::Active)
            .unwrap();
        let mut syncs = 0;
        let r4 = pfx_sync_of(4).build_sync_interest().unwrap();
        let arrived = r4s_prefixes_arrive(fetcher(), 4, |ears| {
            let _ = ears
                .sync
                .process_sync_interest(&recorded, FaceId(9), SyncKind::Active);
            syncs += 1;
            // The stranger was there first.
            if syncs == 2 {
                ears.pfx_sync.process_sync_interest(&r4).unwrap();
            }
        });
        assert!(arrived.await);
    }

    /// r2, trusted, keeps saying that r3, whose prefixes are known, has new
    /// ones, and lets nobody fetch them: r4's have their turn.
    #[tokio::test(start_paused = true)]
    async fn a_liar_about_a_known_router_holds_up_no_others() {
        let (face, fetcher) = fetcher();
        let r3_at = |seq| NeighborAdvance {
            name: name("/ndn/r3"),
            boot: 5,
            seq,
        };
        fetcher.pfx_sync.mark_fetched(&r3_at(1));
        let liar = pfx_sync_of(2);
        let r4 = pfx_sync_of(4).build_sync_interest().unwrap();
        let mut syncs = 1;
        let arrived = r4s_prefixes_arrive((face, fetcher), 4, |ears| {
            syncs += 1;
            liar.mark_fetched(&r3_at(syncs));
            let lie = liar.build_sync_interest().unwrap();
            ears.pfx_sync.process_sync_interest(&lie).unwrap();
            if syncs == 3 {
                ears.pfx_sync.process_sync_interest(&r4).unwrap();
            }
        });
        assert!(arrived.await);
    }

    fn r2_advance() -> NeighborAdvance {
        NeighborAdvance {
            name: name("/ndn/r2"),
            boot: 5,
            seq: 1,
        }
    }

    /// Answer the next Interest on `face` with r2's advertisement, or with a
    /// forgery of it.
    async fn answer(face: &ndn_face::local::InProcFace, genuine: bool) {
        use ndn_security::SignWith as _;
        use ndn_transport::Transport as _;
        let asked = Interest::decode(face.recv_bytes().await.unwrap()).unwrap();
        let data = only_segment((*asked.name).clone(), b"");
        let data = match genuine {
            true => data.sign_with_sync(&router_key(2)).unwrap(),
            false => data.sign_digest_sha256(),
        };
        face.send_bytes(data).await.unwrap();
    }

    /// A forgery uses up the Interest the genuine answer was to meet: it is
    /// asked for again at once, but not for as long as forgeries come.
    #[tokio::test(start_paused = true)]
    async fn a_forged_answer_is_asked_about_again_at_once() {
        for (forgeries, had) in [(3, true), (4, false)] {
            let (face, mut fetcher) = fetcher();
            let started = tokio::time::Instant::now();
            let answers = async {
                for _ in 0..forgeries {
                    answer(&face, false).await;
                }
                answer(&face, true).await;
                std::future::pending::<()>().await
            };
            let adv = r2_advance();
            let fetched = tokio::select! {
                fetched = fetcher.fetch(
                    DvSync::peer_advertisement_data_name(&adv.name, adv.boot, adv.seq),
                    &adv.name,
                    Arc::clone(fetcher.sync.trust()),
                ) => fetched,
                _ = answers => unreachable!(),
            };
            assert_eq!(fetched.is_ok(), had, "{forgeries} forgeries: {fetched:?}");
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }

    /// The neighbour was given up while its advertisement was on its way:
    /// this router then has no routes through it.
    #[tokio::test(start_paused = true)]
    async fn an_advertisement_that_outlives_its_neighbour_is_not_kept() {
        let (face, mut fetcher) = fetcher();
        let adv = r2_advance();
        let (fetched, ()) = tokio::join!(fetcher.advertisement(&adv), answer(&face, true));
        assert!(fetched.is_err());
        assert!(fetcher.rib.best_route(&name("/ndn/r2")).is_none());
    }

    /// A silent neighbour's FIB entry goes with it: it may lead to whoever
    /// replayed it last.
    #[test]
    fn a_dead_neighbour_leaves_no_fib_entry() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer = DvSync::new(name("/ndn"), name("/r2"), 200);
        let wire = peer.build_sync_interest(SyncKind::Active).unwrap();
        let ctx = TrackCtx::new();
        proto.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);
        proto.on_tick(ctx.now + Duration::from_secs(30), &ctx);
        assert_eq!(ctx.fib_removes(), []);
        proto.on_tick(ctx.now + Duration::from_secs(61), &ctx);
        let prefix = DvSync::peer_advertisement_data_prefix(&name("/r2"));
        assert_eq!(ctx.fib_removes(), [(prefix, FaceId(7), DV_PROTOCOL_ID)]);
        assert_eq!(proto.sync().neighbor_face(&name("/r2")), None);
    }

    /// A neighbour whose face is gone is live on none: its same number binds
    /// it to the face it comes back on.
    #[test]
    fn a_neighbour_comes_back_on_another_face_when_its_own_is_gone() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer = DvSync::new(name("/ndn"), name("/r2"), 200);
        let wire = peer.build_sync_interest(SyncKind::Active).unwrap();
        let ctx = TrackCtx::new();
        proto.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);
        proto.on_inbound(&wire, FaceId(9), &InboundMeta::none(), &ctx);
        let bound = |face| Some((FaceId(face), true));
        assert_eq!(proto.sync().neighbor_face(&name("/r2")), bound(7));
        proto.on_face_down(FaceId(7), &ctx);
        proto.on_inbound(&wire, FaceId(9), &InboundMeta::none(), &ctx);
        assert_eq!(proto.sync().neighbor_face(&name("/r2")), bound(9));
    }

    /// A router's Prefix Data changes its own prefixes only.
    #[test]
    fn a_router_announces_no_prefix_for_another() {
        let ops = PrefixTable::new(name("/ndn/r3")).snap();
        let wire = DataBuilder::new(name("/x"), &ops.encode_content()).sign_digest_sha256();
        let data = Data::decode(wire).unwrap();
        assert_eq!(own_prefixes(&data, &name("/ndn/r3")), Ok(ops));
        let why = own_prefixes(&data, &name("/ndn/r2")).unwrap_err();
        assert!(why.contains("/ndn/r3"), "{why}");
    }

    #[test]
    fn first_tick_emits_active_sync_to_every_neighbour_face() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let ctx = TrackCtx::new();
        ctx.add_neighbor(name("/r2"), FaceId(7));
        ctx.add_neighbor(name("/r3"), FaceId(8));
        proto.on_tick(ctx.now, &ctx);
        let sent = ctx.sent();
        // Each neighbour gets both an active Adv Sync AND a Pfx Sync
        // Interest. 2 neighbours × 2 emissions = 4 packets.
        assert_eq!(sent.len(), 4);
        let faces: Vec<FaceId> = sent.iter().map(|(f, _)| *f).collect();
        // Each face appears twice (once per protocol leg).
        assert_eq!(faces.iter().filter(|&&f| f == FaceId(7)).count(), 2);
        assert_eq!(faces.iter().filter(|&&f| f == FaceId(8)).count(), 2);
    }

    #[test]
    fn on_tick_respects_sync_intervals() {
        // Two consecutive ticks within the interval emit only on
        // the first tick (subsequent ticks are gated by last_*_emit).
        let mut cfg = DvConfig::new(name("/ndn"), name("/r1"), 100);
        cfg.adv_sync_interval = Duration::from_secs(60);
        cfg.pfx_sync_interval = Duration::from_secs(60);
        let proto = DvProtocol::new(cfg);
        let ctx = TrackCtx::new();
        ctx.add_neighbor(name("/r2"), FaceId(7));
        proto.on_tick(ctx.now, &ctx);
        let first_count = ctx.sent().len();
        // Second tick 1 s later — both intervals are 60 s, so should NOT emit.
        let later = ctx.now + Duration::from_secs(1);
        proto.on_tick(later, &ctx);
        assert_eq!(
            ctx.sent().len(),
            first_count,
            "tick within interval must not re-emit",
        );
        // Should be exactly 2 emissions on the first tick (active adv
        // + pfx); passive is empty.
        assert_eq!(first_count, 2);
    }

    /// A changed advertisement is announced at the next tick, actively and
    /// passively, without waiting out the sync interval.
    #[test]
    fn on_tick_announces_a_changed_advertisement_at_once() {
        let mut cfg = DvConfig::new(name("/ndn"), name("/r1"), 100);
        cfg.adv_sync_interval = Duration::from_secs(60);
        cfg.pfx_sync_interval = Duration::from_secs(60);
        let proto = DvProtocol::new(cfg);
        let peer = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r3"), 300);
        let ctx = TrackCtx::new();
        ctx.add_neighbor(name("/r2"), FaceId(7));
        proto.on_inbound(
            &peer.build_sync_interest(SyncKind::Passive).unwrap(),
            FaceId(9),
            &InboundMeta::none(),
            &ctx,
        );
        proto.on_tick(ctx.now, &ctx);
        let first = ctx.sent().len();

        proto.adv_changed.store(true, Ordering::Release);
        proto.on_tick(ctx.now + Duration::from_secs(1), &ctx);
        let announced: Vec<FaceId> = ctx.sent()[first..].iter().map(|(f, _)| *f).collect();
        assert_eq!(announced, vec![FaceId(7), FaceId(9)], "active and passive");

        proto.on_tick(ctx.now + Duration::from_secs(2), &ctx);
        assert_eq!(ctx.sent().len(), first + 2, "announced once");
    }

    #[test]
    fn on_tick_emits_passive_sync_to_recorded_passive_faces() {
        // /r2 sends us a passive sync first; the on_tick after should
        // send a passive Sync back on the same face.
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        peer.publish_next();
        let passive_in = peer.build_sync_interest(SyncKind::Passive).unwrap();
        let ctx = TrackCtx::new();
        proto.on_inbound(&passive_in, FaceId(9), &InboundMeta::none(), &ctx);

        proto.on_tick(ctx.now, &ctx);
        // Sent packets include a passive Sync to face 9 (no active
        // since there are no neighbours in the NeighborTable).
        let sent = ctx.sent();
        assert!(
            sent.iter().any(|(f, _)| *f == FaceId(9)),
            "passive sync must be sent on face 9: {:?}",
            sent.iter().map(|(f, _)| f).collect::<Vec<_>>()
        );
    }

    /// A sync with news wakes the fetcher, which finds one fetch however
    /// often the news came.
    #[test]
    fn on_inbound_queues_one_fetch_and_wakes_the_fetcher() {
        use futures::FutureExt;
        let proto_r1 = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        peer.publish_next();
        let wire = peer.build_sync_interest(SyncKind::Active).unwrap();
        let ctx = TrackCtx::new();
        proto_r1.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);
        proto_r1.on_inbound(&wire, FaceId(7), &InboundMeta::none(), &ctx);

        assert!(proto_r1.fetch_queued.notified().now_or_never().is_some());
        let sync = proto_r1.sync();
        assert_eq!(sync.next_fetch(), Some(name("/r2")));
        let advance = sync.start_fetch(&name("/r2")).unwrap();
        assert_eq!((advance.boot, advance.seq), (200, 1));
        assert_eq!(sync.next_fetch(), None);
    }

    #[test]
    fn build_adv_data_response_returns_some_for_current_name() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        // The first advertisement is published at seq 1.
        let seq = proto.sync().current_seq();
        assert_eq!(seq, 1);
        // Stage 7b — segmented name: `/.../t=/v=/seg=0`. ndnd consumer
        // expresses Interest at this segmented name.
        let expected_name = proto
            .sync()
            .advertisement_data_name(100, seq)
            .append_segment(0);
        let resp = proto
            .build_adv_data_response(&expected_name)
            .expect("current name must return Some(Data wire bytes)");
        // Round-trip: decoded Data has matching name and content
        // parseable as Advertisement.
        let data = ndn_packet::Data::decode(resp).expect("valid Data");
        assert_eq!(*data.name, expected_name);
        let content = data.content().expect("non-empty content");
        let content_bytes = bytes::Bytes::copy_from_slice(content);
        let adv = Advertisement::decode_content(&content_bytes).expect("valid Advertisement TLV");
        // Self at cost 0 is always in our advertisement (per Stage 3).
        assert!(
            adv.entries
                .iter()
                .any(|e| e.destination == name("/r1") && e.cost == 0)
        );
    }

    #[test]
    fn build_adv_data_response_returns_none_for_stale_name() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        // Request seq=99 (we've never published that).
        let stale = proto.sync().advertisement_data_name(100, 99);
        assert!(
            proto.build_adv_data_response(&stale).is_none(),
            "stale (boot, seq) request must return None",
        );
        // Different boot timestamp also misses.
        let wrong_boot = proto.sync().advertisement_data_name(999, 1);
        assert!(proto.build_adv_data_response(&wrong_boot).is_none());
    }

    /// The Data served for a `(boot, seq)` never changes: a RIB change is
    /// served once published, under the next seq.
    #[test]
    fn build_adv_data_response_serves_the_published_advertisement() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let served = |seq: u64| {
            let requested = proto
                .sync()
                .advertisement_data_name(100, seq)
                .append_segment(0);
            proto.build_adv_data_response(&requested).map(|resp| {
                let data = ndn_packet::Data::decode(resp).unwrap();
                let content = bytes::Bytes::copy_from_slice(data.content().unwrap());
                Advertisement::decode_content(&content).unwrap()
            })
        };
        let teaches_r2 =
            |adv: &Advertisement| adv.entries.iter().any(|e| e.destination == name("/r2"));
        let peer_adv = Advertisement {
            entries: vec![crate::protocols::dv::tlv::AdvEntry {
                destination: name("/r2"),
                next_hop: name("/x"),
                cost: 2,
                other_cost: 4,
            }],
        };
        proto.rib().apply_advertisement(&name("/peer"), &peer_adv);
        assert!(!teaches_r2(&served(1).unwrap()), "seq 1 keeps its content");

        assert_eq!(
            proto.sync().publish(&proto.rib().produce_advertisement()),
            Some(2)
        );
        assert!(served(1).is_none(), "only the current seq is served");
        assert!(teaches_r2(&served(2).unwrap()));
    }

    #[test]
    fn pfx_sync_starts_with_independent_seq() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        // Adv Sync and Pfx Sync each have their own seq counter.
        // The first advertisement is published at Adv seq 1; Pfx has none yet.
        assert_eq!(proto.sync().current_seq(), 1);
        assert_eq!(proto.pfx_sync().current_seq(), 0);
        proto.sync().publish_next();
        assert_eq!(proto.sync().current_seq(), 2);
        assert_eq!(proto.pfx_sync().current_seq(), 0);
        proto.pfx_sync().advance_seq();
        assert_eq!(proto.sync().current_seq(), 2);
        assert_eq!(proto.pfx_sync().current_seq(), 1);
    }

    #[test]
    fn first_tick_also_emits_pfx_sync() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let ctx = TrackCtx::new();
        ctx.add_neighbor(name("/r2"), FaceId(7));
        proto.on_tick(ctx.now, &ctx);
        // 1 active Adv Sync + 1 Pfx Sync to face 7 = 2 packets.
        assert_eq!(ctx.sent().len(), 2);
        // Verify one of them is a Pfx Sync (name has the sync group prefix).
        let pfx_group = proto.pfx_sync().sync_group_prefix();
        let pfx_sent = ctx.sent().iter().any(|(_, pkt)| {
            if let Ok(interest) = ndn_packet::Interest::decode(pkt.clone()) {
                interest.name.has_prefix(&pfx_group)
            } else {
                false
            }
        });
        assert!(pfx_sent, "at least one Pfx Sync Interest must be emitted");
    }

    #[test]
    fn build_pfx_data_response_returns_some_for_current_name() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        // Announce some prefixes so the snap is non-trivial.
        proto.prefix_table().announce_local(name("/shop"), 1);
        proto.prefix_table().announce_local(name("/news"), 2);
        let seq = proto.pfx_sync().advance_seq();

        let expected_name = proto
            .pfx_sync()
            .prefix_data_name(100, seq)
            .append_segment(0);
        let resp =
            super::build_pfx_data_response(&proto.pfx_sync, &proto.prefix_table, &expected_name)
                .expect("current pfx name must return Some");

        let data = ndn_packet::Data::decode(resp).expect("valid Data");
        assert_eq!(*data.name, expected_name);
        let content = bytes::Bytes::copy_from_slice(data.content().unwrap());
        let ops = crate::protocols::dv::tlv::PrefixOpList::decode_content(&content)
            .expect("valid PrefixOpList");
        // Snap always carries Reset = true.
        assert!(ops.reset);
        assert!(ops.adds.iter().any(|a| a.name == name("/shop")));
        assert!(ops.adds.iter().any(|a| a.name == name("/news")));
    }

    #[test]
    fn build_pfx_data_response_returns_none_for_stale_name() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        proto.pfx_sync().advance_seq();
        let stale = proto.pfx_sync().prefix_data_name(100, 999);
        assert!(
            super::build_pfx_data_response(&proto.pfx_sync, &proto.prefix_table, &stale).is_none(),
        );
    }

    fn hop(face: u64, cost: u32) -> NextHop {
        NextHop {
            face: FaceId(face),
            cost,
        }
    }

    fn update(prefix: &str, hops: Vec<NextHop>) -> FibUpdate {
        FibUpdate {
            prefix: name(prefix),
            next_hops: hops,
        }
    }

    #[test]
    fn diff_plan_empty_to_empty_is_noop() {
        let prev = HashMap::new();
        let (plan, new_state) = super::compute_diff_plan(&prev, vec![]);
        assert!(plan.adds.is_empty());
        assert!(plan.removes.is_empty());
        assert!(plan.affected.is_empty());
        assert!(new_state.is_empty());
    }

    #[test]
    fn diff_plan_empty_to_one_prefix_adds() {
        let prev = HashMap::new();
        let (plan, _) = super::compute_diff_plan(&prev, vec![update("/p", vec![hop(7, 3)])]);
        assert_eq!(plan.adds.len(), 1);
        assert_eq!(plan.adds[0].0, name("/p"));
        assert_eq!(plan.adds[0].1.face, FaceId(7));
        assert_eq!(plan.adds[0].1.cost, 3);
        assert!(plan.removes.is_empty());
        assert!(plan.affected.contains(&name("/p")));
    }

    #[test]
    fn diff_plan_removed_prefix_emits_removes() {
        let mut prev = HashMap::new();
        prev.insert(name("/p"), vec![hop(7, 3), hop(8, 5)]);
        let (plan, new_state) = super::compute_diff_plan(&prev, vec![]);
        assert_eq!(plan.removes.len(), 2);
        assert!(
            plan.removes
                .iter()
                .any(|(n, f)| n == &name("/p") && f == &FaceId(7))
        );
        assert!(
            plan.removes
                .iter()
                .any(|(n, f)| n == &name("/p") && f == &FaceId(8))
        );
        assert!(plan.adds.is_empty());
        assert!(plan.affected.contains(&name("/p")));
        assert!(new_state.is_empty());
    }

    #[test]
    fn diff_plan_unchanged_prefix_is_noop() {
        let mut prev = HashMap::new();
        prev.insert(name("/p"), vec![hop(7, 3)]);
        let (plan, _) = super::compute_diff_plan(&prev, vec![update("/p", vec![hop(7, 3)])]);
        assert!(plan.adds.is_empty());
        assert!(plan.removes.is_empty());
        assert!(
            plan.affected.is_empty(),
            "no delta = no apply_to_fib needed"
        );
    }

    #[test]
    fn diff_plan_cost_change_replaces_via_add() {
        // rib.add is idempotent for (prefix, face, origin); cost
        // update is just another `add` call. No explicit remove.
        let mut prev = HashMap::new();
        prev.insert(name("/p"), vec![hop(7, 3)]);
        let (plan, _) = super::compute_diff_plan(&prev, vec![update("/p", vec![hop(7, 5)])]);
        assert_eq!(plan.adds.len(), 1);
        assert_eq!(plan.adds[0].1.cost, 5);
        assert!(plan.removes.is_empty());
        assert!(plan.affected.contains(&name("/p")));
    }

    #[test]
    fn diff_plan_face_change_emits_add_and_remove() {
        // Same prefix, different face: add new, remove old.
        let mut prev = HashMap::new();
        prev.insert(name("/p"), vec![hop(7, 3)]);
        let (plan, _) = super::compute_diff_plan(&prev, vec![update("/p", vec![hop(9, 4)])]);
        assert_eq!(plan.adds.len(), 1);
        assert_eq!(plan.adds[0].1.face, FaceId(9));
        assert_eq!(plan.removes.len(), 1);
        assert_eq!(plan.removes[0].1, FaceId(7));
        assert!(plan.affected.contains(&name("/p")));
    }

    #[test]
    fn diff_plan_multipath_grows() {
        // Prev: prefix via face 7. New: same via 7 + new via 9.
        let mut prev = HashMap::new();
        prev.insert(name("/p"), vec![hop(7, 3)]);
        let (plan, _) =
            super::compute_diff_plan(&prev, vec![update("/p", vec![hop(7, 3), hop(9, 5)])]);
        // Only the new face is added; existing one unchanged.
        assert_eq!(plan.adds.len(), 1);
        assert_eq!(plan.adds[0].1.face, FaceId(9));
        assert!(plan.removes.is_empty());
    }

    #[test]
    fn diff_plan_multipath_shrinks() {
        // Prev: prefix via faces 7, 9. New: only 7.
        let mut prev = HashMap::new();
        prev.insert(name("/p"), vec![hop(7, 3), hop(9, 5)]);
        let (plan, _) = super::compute_diff_plan(&prev, vec![update("/p", vec![hop(7, 3)])]);
        assert_eq!(plan.removes.len(), 1);
        assert_eq!(plan.removes[0].1, FaceId(9));
        assert!(plan.adds.is_empty());
    }

    #[test]
    fn notify_is_arc_clonable_into_tasks() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r"), 100));
        let n1 = Arc::clone(&proto.notify_recompute);
        let n2 = Arc::clone(&proto.notify_recompute);
        n1.notify_one(); // doesn't panic; multiple clones share the same Notify
        assert!(Arc::ptr_eq(&n1, &n2));
    }

    #[test]
    fn on_face_down_clears_passive_binding() {
        let proto = DvProtocol::new(DvConfig::new(name("/ndn"), name("/r1"), 100));
        let peer = crate::protocols::dv::sync::DvSync::new(name("/ndn"), name("/r2"), 200);
        peer.publish_next();
        let wire = peer.build_sync_interest(SyncKind::Passive).unwrap();
        let ctx = TrackCtx::new();
        proto.on_inbound(&wire, FaceId(9), &InboundMeta::none(), &ctx);
        assert!(proto.passive_faces.read().unwrap().contains_key(&FaceId(9)));

        proto.on_face_down(FaceId(9), &ctx);
        assert!(!proto.passive_faces.read().unwrap().contains_key(&FaceId(9)));
    }
}
