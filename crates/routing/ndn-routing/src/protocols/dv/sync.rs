//! ndn-dv Advertisement Sync — wire layer + face/active tracking.
//!
//! Wraps [`SvsLocal`] (from `ndn-sync`) with:
//! - SPEC-compliant name builders for the four `/localhop` prefixes
//!   per `ndnd/dv/SPEC.md` §2.
//! - Sync Interest construction: the Interest carries a Data packet in
//!   `ApplicationParameters`, mirroring ndnd's
//!   `advert_sync.go::sendSyncInterestImpl`. Inner Data content is the
//!   SVS v3 state vector.
//! - Per-neighbour face tracking with active-wins-over-passive precedence
//!   per `ndnd/dv/table/neighbor_table.go::RecvPing`.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_sync::{NeighborAdvance, SvsLocal, SvsLocalError, decode_svs_data};
use ndn_transport::FaceId;
use parking_lot::Mutex;

use crate::protocols::dv::fetches::{FetchTracker, known, refuse_far_ahead};
use crate::protocols::dv::signing::DvTrustHandle;
use crate::protocols::dv::tlv::Advertisement;

const KW_DV: &[u8] = b"DV";
const KW_ADS: &[u8] = b"ADS";
const KW_ACT: &[u8] = b"ACT";
const KW_PSV: &[u8] = b"PSV";
const KW_ADV: &[u8] = b"ADV";
const KW_SYNC: &[u8] = b"SYNC";
const LOCALHOP: &[u8] = b"localhop";

/// `Active` Sync Interests are sent to an explicitly configured
/// neighbour, FIB-routed via the active prefix. `Passive` are sent on
/// the incoming face of a prior sync, FIB-routed via the passive prefix.
/// Per SPEC.md §4 *Advertisement Broadcast*, active wins over passive
/// for face-routing purposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncKind {
    Active,
    Passive,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DvSyncError {
    InterestDecode,
    /// ndn-dv sync always carries a Data packet in AppParam (SPEC.md §4).
    MissingAppParam,
    DataDecode,
    Svs(SvsLocalError),
    /// This router's own, sent back by a neighbour that forwards it.
    Own,
    /// Well-formed, but not to be believed; why. It changed nothing.
    Refused(String),
}

impl From<SvsLocalError> for DvSyncError {
    fn from(err: SvsLocalError) -> Self {
        DvSyncError::Svs(err)
    }
}

impl std::fmt::Display for DvSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DvSyncError::InterestDecode => write!(f, "sync Interest decode failed"),
            DvSyncError::MissingAppParam => {
                write!(
                    f,
                    "sync Interest missing AppParam (Data-in-AppParam required)"
                )
            }
            DvSyncError::DataDecode => write!(f, "sync Interest AppParam is not a valid Data"),
            DvSyncError::Svs(e) => write!(f, "sync state-vector codec: {e}"),
            DvSyncError::Own => write!(f, "it is this router's own"),
            DvSyncError::Refused(why) => write!(f, "refused: {why}"),
        }
    }
}

impl std::error::Error for DvSyncError {}

/// A neighbour whose tracked face just changed. Stage 3 will translate
/// this into FIB updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaceChange {
    pub neighbor: Name,
    pub old_face: Option<FaceId>,
    pub new_face: FaceId,
    /// Whether the new face is `active` (true) or `passive` (false).
    /// Once a face is bound as active, subsequent passive syncs from
    /// the same neighbour are ignored for face-update purposes.
    pub now_active: bool,
}

/// Outcome of processing one incoming Sync Interest.
#[derive(Clone, Debug, Default)]
pub struct SyncReceipt {
    /// Neighbours whose newest `(boot, seq)` has no applied advertisement
    /// and no fetch queued — caller queues a fetch of
    /// `/localhop/<neighbor>/32=DV/32=ADV/t=<boot>/v=<seq>`, taken with
    /// [`DvSync::start_fetch`].
    pub fetches: Vec<NeighborAdvance>,
    /// Neighbours whose face binding changed — caller may need to
    /// update FIB.
    pub face_changes: Vec<FaceChange>,
}

/// Mirrors ndnd's `NeighborState` (`dv/table/neighbor_table.go`).
#[derive(Clone, Debug)]
struct FaceBinding {
    face_id: FaceId,
    is_active: bool,
    /// The newest `(boot, seq)` that came by this face.
    number: (u64, u64),
    /// The face went down: whichever the neighbour comes back on takes over.
    gone: bool,
    /// Updated by [`DvSync::update_face`] on every receipt; drives
    /// dead-neighbour detection.
    last_seen: Instant,
}

/// Owned by a router. Combines [`SvsLocal`] (self + neighbour
/// `(boot, seq)` tracking) with face/active state, the published
/// advertisement, and which neighbours' advertisements are applied.
/// Pure state + codec; no I/O.
pub struct DvSync {
    network: Name,
    router: Name,
    svs: SvsLocal,
    /// Content of the advertisement published at the current seq. It
    /// changes only together with the seq, so the Data served for a
    /// `(boot, seq)` never changes.
    advertised: Mutex<Bytes>,
    /// Which neighbours' advertisements are applied or queued for fetch.
    fetches: FetchTracker,
    faces: RwLock<HashMap<Name, FaceBinding>>,
    trust: DvTrustHandle,
}

impl DvSync {
    pub fn with_trust(network: Name, router: Name, boot: u64, trust: DvTrustHandle) -> Self {
        Self {
            network,
            router: router.clone(),
            svs: SvsLocal::new(router, boot),
            advertised: Mutex::new(Advertisement::default().encode_content()),
            fetches: FetchTracker::default(),
            faces: RwLock::new(HashMap::new()),
            trust,
        }
    }

    pub fn trust(&self) -> &DvTrustHandle {
        &self.trust
    }

    /// `/localhop/<network>/32=DV/32=ADS/32=ACT` — the FIB-routed
    /// prefix for active Sync Interests.
    pub fn active_sync_prefix(&self) -> Name {
        let mut name = localhop().append_components(self.network.components());
        name = name
            .append_component(NameComponent::keyword(Bytes::from_static(KW_DV)))
            .append_component(NameComponent::keyword(Bytes::from_static(KW_ADS)))
            .append_component(NameComponent::keyword(Bytes::from_static(KW_ACT)));
        name
    }

    /// `/localhop/<network>/32=DV/32=ADS/32=PSV` — the FIB-routed
    /// prefix for passive Sync Interests.
    pub fn passive_sync_prefix(&self) -> Name {
        let mut name = localhop().append_components(self.network.components());
        name = name
            .append_component(NameComponent::keyword(Bytes::from_static(KW_DV)))
            .append_component(NameComponent::keyword(Bytes::from_static(KW_ADS)))
            .append_component(NameComponent::keyword(Bytes::from_static(KW_PSV)));
        name
    }

    /// `/localhop/<router>/32=DV/32=ADV/32=SYNC` — the name of the
    /// Data packet carried inside an outgoing Sync Interest's
    /// AppParam (per ndnd's `advert_sync.go`).
    pub fn sync_data_name(&self) -> Name {
        Self::peer_sync_data_name(&self.router)
    }

    /// Same shape as [`Self::sync_data_name`] but for an arbitrary peer.
    pub fn peer_sync_data_name(peer: &Name) -> Name {
        Self::peer_advertisement_data_prefix(peer)
            .append_component(NameComponent::keyword(Bytes::from_static(KW_SYNC)))
    }

    /// `/localhop/<router>/32=DV/32=ADV/t=<boot>/v=<seq>` — name of
    /// an Advertisement Data packet (fetch target).
    pub fn advertisement_data_name(&self, boot: u64, seq: u64) -> Name {
        Self::peer_advertisement_data_name(&self.router, boot, seq)
    }

    /// `/localhop/<router>/32=DV/32=ADV` — the prefix under which
    /// every Advertisement Data variant for this router lives.
    /// A FIB entry under this prefix routes peer fetches to the
    /// producer face.
    pub fn advertisement_data_prefix(&self) -> Name {
        let mut name = localhop().append_components(self.router.components());
        name = name
            .append_component(NameComponent::keyword(Bytes::from_static(KW_DV)))
            .append_component(NameComponent::keyword(Bytes::from_static(KW_ADV)));
        name
    }

    /// Same shape as [`Self::advertisement_data_name`] but for an
    /// arbitrary peer.
    pub fn peer_advertisement_data_name(peer: &Name, boot: u64, seq: u64) -> Name {
        let mut name = Self::peer_advertisement_data_prefix(peer);
        name = name
            .append_component(NameComponent::timestamp(boot))
            .append_component(NameComponent::version(seq));
        name
    }

    /// `/localhop/<peer>/32=DV/32=ADV` — peer-published Adv Data
    /// prefix. `DvProtocol::on_inbound` installs a bootstrap FIB
    /// entry under this so the follow-up Adv Data fetch reaches the
    /// peer on first contact.
    pub fn peer_advertisement_data_prefix(peer: &Name) -> Name {
        let mut name = localhop().append_components(peer.components());
        name = name
            .append_component(NameComponent::keyword(Bytes::from_static(KW_DV)))
            .append_component(NameComponent::keyword(Bytes::from_static(KW_ADV)));
        name
    }

    pub fn router_name(&self) -> &Name {
        &self.router
    }
    pub fn network(&self) -> &Name {
        &self.network
    }
    pub fn boot(&self) -> u64 {
        self.svs.boot()
    }
    pub fn current_seq(&self) -> u64 {
        self.svs.current_seq()
    }

    /// Publish `adv` as this router's advertisement. One that differs from
    /// the published advertisement advances the seq, so neighbours fetch
    /// it; returns the new seq. The published one changes nothing.
    pub fn publish(&self, adv: &Advertisement) -> Option<u64> {
        let content = adv.encode_content();
        let mut advertised = self.advertised.lock();
        if *advertised == content {
            return None;
        }
        // Under the lock, so `published` never pairs a seq with other content.
        let seq = self.svs.advance_seq();
        *advertised = content;
        Some(seq)
    }

    /// The published advertisement's seq and content, read together.
    pub fn published(&self) -> (u64, Bytes) {
        let advertised = self.advertised.lock();
        (self.svs.current_seq(), advertised.clone())
    }

    /// Take `neighbor`'s queued fetch: its newest known `(boot, seq)`,
    /// unless that advertisement is already applied.
    pub fn start_fetch(&self, neighbor: &Name) -> Option<NeighborAdvance> {
        self.fetches.start(&self.svs, neighbor)
    }

    /// A neighbour whose queued fetch to start now.
    pub fn next_fetch(&self) -> Option<Name> {
        self.fetches.next()
    }

    /// Record that `adv`'s advertisement was fetched and applied.
    pub fn mark_fetched(&self, adv: &NeighborAdvance) {
        self.fetches.applied(adv);
    }

    pub fn neighbor_seq(&self, name: &Name) -> Option<(u64, u64)> {
        self.svs.neighbor(name).map(|s| (s.boot, s.seq))
    }

    pub fn tracked_neighbor_count(&self) -> usize {
        self.svs.neighbors().len()
    }

    pub fn neighbor_face(&self, name: &Name) -> Option<(FaceId, bool)> {
        let faces = self.faces.read().expect("DvSync::faces poisoned");
        faces.get(name).map(|b| (b.face_id, b.is_active))
    }

    /// Both `Active` and `Passive` carry the same payload (a self-only
    /// state vector wrapped in a Data packet); the receiver
    /// distinguishes by which prefix the Interest matched on the FIB.
    ///
    /// `None` when it could not be signed.
    pub fn build_sync_interest(&self, kind: SyncKind) -> Option<Bytes> {
        let sv_bytes = self.svs.encode_self_state_vector();
        let inner_data = self
            .trust
            .sign(DataBuilder::new(self.sync_data_name(), &sv_bytes).freshness(Duration::ZERO))?;

        let interest_name = match kind {
            SyncKind::Active => self.active_sync_prefix(),
            SyncKind::Passive => self.passive_sync_prefix(),
        };
        Some(
            InterestBuilder::new(interest_name)
                .lifetime(Duration::from_millis(1000))
                .hop_limit(2) // SPEC.md §4: HopLimit of 2, localhop
                .app_parameters(inner_data.to_vec())
                .build(),
        )
    }

    /// Per SPEC.md §4 step 6, the incoming face of a Sync Interest is
    /// used to set up data routes to that neighbour. Per step 3, an
    /// active sync wins over a passive sync for face routing when both
    /// apply.
    ///
    /// Only the router whose Sync Data it is is heard, of itself alone. The
    /// reference takes every entry of the vector.
    pub fn process_sync_interest(
        &self,
        interest_bytes: &Bytes,
        incoming_face: FaceId,
        kind: SyncKind,
    ) -> Result<SyncReceipt, DvSyncError> {
        let interest =
            Interest::decode(interest_bytes.clone()).map_err(|_| DvSyncError::InterestDecode)?;
        let app_param = interest
            .app_parameters()
            .cloned()
            .ok_or(DvSyncError::MissingAppParam)?;

        let data = Data::decode(app_param).map_err(|_| DvSyncError::DataDecode)?;
        if *data.name == self.sync_data_name() {
            return Err(DvSyncError::Own);
        }
        let content = data.content().cloned().unwrap_or_default();
        let entry = decode_svs_data(&content)?
            .into_iter()
            .find(|e| Self::peer_sync_data_name(&e.name) == *data.name)
            .ok_or_else(|| {
                DvSyncError::Refused(format!("{} says nothing of its own router", data.name))
            })?;
        self.trust
            .check(&data, &entry.name)
            .map_err(DvSyncError::Refused)?;
        refuse_far_ahead([&entry]).map_err(DvSyncError::Refused)?;
        // It carries no time: one of before a restart verifies for good, and
        // whoever kept it could draw the neighbour's routes to its own face.
        if known(&self.svs, &entry.name) > Some((entry.boot, entry.seq)) {
            return Err(DvSyncError::Refused(format!(
                "it is older than what {} sent before",
                entry.name
            )));
        }

        let is_active = kind == SyncKind::Active;
        let number = (entry.boot, entry.seq);
        let face_change = self.update_face(&entry.name, incoming_face, is_active, number);
        // A newer state, or one whose fetch failed: fetch it, unless queued.
        self.svs.apply_entry(&entry);
        Ok(SyncReceipt {
            fetches: self
                .fetches
                .queue(&self.svs, &entry.name)
                .into_iter()
                .collect(),
            face_changes: face_change.into_iter().collect(),
        })
    }

    /// Bind `neighbor` to the face its Sync Interest came by. Returns a
    /// [`FaceChange`] if that is another face than before.
    ///
    /// As in `ndnd/dv/table/neighbor_table.go::RecvPing` an active binding
    /// shadows passive syncs from elsewhere. Unlike there, a live binding
    /// moves only with a newer number: a Sync Interest can be recorded and
    /// sent again, as active if it was passive, which nothing signed says.
    fn update_face(
        &self,
        neighbor: &Name,
        face_id: FaceId,
        is_active: bool,
        number: (u64, u64),
    ) -> Option<FaceChange> {
        let mut faces = self.faces.write().expect("DvSync::faces poisoned");
        let mut old_face = None;
        if let Some(binding) = faces.get_mut(neighbor) {
            let newer = number > binding.number;
            if binding.face_id == face_id && !binding.gone {
                binding.last_seen = Instant::now();
                binding.number = number;
                binding.is_active |= is_active && newer;
                return None;
            }
            let shadowed = binding.is_active && !is_active;
            if !binding.gone && (shadowed || !newer) {
                return None;
            }
            old_face = Some(binding.face_id);
        }
        faces.insert(
            neighbor.clone(),
            FaceBinding {
                face_id,
                is_active,
                number,
                gone: false,
                last_seen: Instant::now(),
            },
        );
        Some(FaceChange {
            neighbor: neighbor.clone(),
            old_face,
            new_face: face_id,
            now_active: is_active,
        })
    }

    /// `face` went down: the neighbours bound to it are bound to the next
    /// they are heard on, or time out.
    pub fn face_down(&self, face: FaceId) {
        let mut faces = self.faces.write().expect("DvSync::faces poisoned");
        for binding in faces.values_mut().filter(|b| b.face_id == face) {
            binding.gone = true;
        }
    }

    /// Names of neighbours whose `last_seen` is older than
    /// `now - dead_interval`. Caller drops the binding via
    /// [`Self::forget_neighbor`] and clears RIB routes through them.
    pub fn dead_neighbors(&self, now: Instant, dead_interval: Duration) -> Vec<Name> {
        let faces = self.faces.read().expect("DvSync::faces poisoned");
        faces
            .iter()
            .filter(|(_, b)| now.duration_since(b.last_seen) >= dead_interval)
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// Drop all that is known of `neighbor`, whose routes the caller drops,
    /// as the reference does: its next Sync Interest makes it a neighbour
    /// anew at any `(boot, seq)`, its clock having perhaps gone back. Returns
    /// the face it was bound to.
    pub fn forget_neighbor(&self, neighbor: &Name) -> Option<FaceId> {
        let mut faces = self.faces.write().expect("DvSync::faces poisoned");
        let binding = faces.remove(neighbor);
        self.svs.forget(neighbor);
        self.fetches.forget(neighbor);
        binding.map(|b| b.face_id)
    }
}

fn localhop() -> Name {
    Name::root().append_component(NameComponent::generic(Bytes::from_static(LOCALHOP)))
}

trait NameAppendExt {
    fn append_components(self, comps: &[NameComponent]) -> Self;
}

impl NameAppendExt for Name {
    fn append_components(mut self, comps: &[NameComponent]) -> Self {
        for c in comps {
            self = self.append_component(c.clone());
        }
        self
    }
}

#[cfg(test)]
impl DvSync {
    /// Verifies nothing.
    pub(crate) fn new(network: Name, router: Name, boot: u64) -> Self {
        let trust = crate::protocols::dv::signing::DvTrust::insecure(None);
        Self::with_trust(network, router, boot, trust.into())
    }

    /// Publish an advertisement that differs from the published one.
    pub(crate) fn publish_next(&self) -> u64 {
        let adv = Advertisement {
            entries: vec![crate::protocols::dv::tlv::AdvEntry {
                destination: self.router.clone(),
                next_hop: self.router.clone(),
                cost: self.current_seq() + 1,
                other_cost: u64::from(crate::protocols::dv::rib::INFINITY),
            }],
        };
        self.publish(&adv)
            .expect("differs from the published advertisement")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn name(s: &str) -> Name {
        Name::from_str(s).expect("valid name")
    }

    fn fresh(router: &str, boot: u64) -> DvSync {
        DvSync::new(name("/ndn"), name(router), boot)
    }

    #[test]
    fn publish_advances_the_seq_only_for_a_new_advertisement() {
        let dv = fresh("/r1", 100);
        assert_eq!(dv.current_seq(), 0);
        let seq = dv.publish_next();
        assert_eq!(seq, 1);
        let (published_seq, content) = dv.published();
        assert_eq!(published_seq, 1);

        let same = Advertisement::decode_content(&content).unwrap();
        assert_eq!(dv.publish(&same), None, "the published one changes nothing");
        assert_eq!(dv.published(), (1, content));

        assert_eq!(dv.publish(&Advertisement::default()), Some(2));
        assert_eq!(
            dv.published(),
            (2, Advertisement::default().encode_content())
        );
    }

    #[test]
    fn active_prefix_matches_spec() {
        let dv = fresh("/r1", 100);
        let p = dv.active_sync_prefix();
        assert_eq!(p.len(), 5); // localhop + ndn + DV + ADS + ACT
        assert_eq!(p.components()[0].value.as_ref(), b"localhop");
        assert_eq!(p.components()[1].value.as_ref(), b"ndn");
        assert_eq!(p.components()[2].value.as_ref(), b"DV");
        assert_eq!(p.components()[3].value.as_ref(), b"ADS");
        assert_eq!(p.components()[4].value.as_ref(), b"ACT");
        // The keyword components use type 0x20 per NDN naming conventions.
        for &i in &[2, 3, 4] {
            assert_eq!(p.components()[i].typ, 0x20);
        }
    }

    #[test]
    fn passive_prefix_matches_spec() {
        let dv = fresh("/r1", 100);
        let p = dv.passive_sync_prefix();
        assert_eq!(p.components()[4].value.as_ref(), b"PSV");
    }

    #[test]
    fn sync_data_name_matches_spec() {
        let dv = fresh("/r1", 100);
        let p = dv.sync_data_name();
        // /localhop/r1/32=DV/32=ADV/32=SYNC
        assert_eq!(p.len(), 5);
        assert_eq!(p.components()[0].value.as_ref(), b"localhop");
        assert_eq!(p.components()[1].value.as_ref(), b"r1");
        assert_eq!(p.components()[2].value.as_ref(), b"DV");
        assert_eq!(p.components()[3].value.as_ref(), b"ADV");
        assert_eq!(p.components()[4].value.as_ref(), b"SYNC");
    }

    #[test]
    fn advertisement_data_name_matches_spec() {
        let dv = fresh("/r1", 100);
        let p = dv.advertisement_data_name(12345, 7);
        // /localhop/r1/32=DV/32=ADV/t=12345/v=7
        assert_eq!(p.len(), 6);
        let comps = p.components();
        assert_eq!(comps[2].value.as_ref(), b"DV");
        assert_eq!(comps[3].value.as_ref(), b"ADV");
        // Timestamp component type = 0x38 (NDN naming conventions).
        assert_eq!(comps[4].typ, 0x38);
        // Version component type = 0x36.
        assert_eq!(comps[5].typ, 0x36);
    }

    #[test]
    fn build_sync_interest_active_is_valid_interest() {
        let dv = fresh("/r1", 100);
        dv.publish_next();
        let wire = dv.build_sync_interest(SyncKind::Active).unwrap();
        let interest = Interest::decode(wire).expect("Sync Interest must be valid");
        // Name should be the active sync prefix (with a trailing
        // ParametersSha256DigestComponent appended by InterestBuilder).
        let comps = interest.name.components();
        // 5 spec-defined components + 1 PSDC = 6
        assert_eq!(comps.len(), 6);
        assert_eq!(comps[4].value.as_ref(), b"ACT");
        // HopLimit must be 2 per SPEC.md §4.
        assert_eq!(interest.hop_limit(), Some(2));
        assert!(interest.app_parameters().is_some());
    }

    #[test]
    fn build_passive_interest_uses_passive_prefix() {
        let dv = fresh("/r1", 100);
        let wire = dv.build_sync_interest(SyncKind::Passive).unwrap();
        let interest = Interest::decode(wire).unwrap();
        assert_eq!(interest.name.components()[4].value.as_ref(), b"PSV");
    }

    #[test]
    fn two_routers_converge_via_active_sync() {
        let r1 = fresh("/r1", 100);
        let r2 = fresh("/r2", 200);

        // r1 publishes an advertisement (seq -> 1) and sends an active sync.
        r1.publish_next();
        let wire = r1.build_sync_interest(SyncKind::Active).unwrap();

        // r2 receives it on face 7 as an active sync.
        let receipt = r2
            .process_sync_interest(&wire, FaceId(7), SyncKind::Active)
            .unwrap();
        assert_eq!(receipt.fetches.len(), 1);
        assert_eq!(receipt.fetches[0].name, name("/r1"));
        assert_eq!(receipt.fetches[0].boot, 100);
        assert_eq!(receipt.fetches[0].seq, 1);
        assert_eq!(receipt.face_changes.len(), 1);
        assert_eq!(receipt.face_changes[0].neighbor, name("/r1"));
        assert_eq!(receipt.face_changes[0].new_face, FaceId(7));
        assert!(receipt.face_changes[0].now_active);

        // Symmetric: r2 sends, r1 receives on face 8.
        r2.publish_next();
        r2.publish_next();
        let wire = r2.build_sync_interest(SyncKind::Active).unwrap();
        let receipt = r1
            .process_sync_interest(&wire, FaceId(8), SyncKind::Active)
            .unwrap();
        assert_eq!(receipt.fetches[0].seq, 2);

        // Both routers now have the other's (boot, seq) tracked.
        assert_eq!(r1.neighbor_seq(&name("/r2")), Some((200, 2)));
        assert_eq!(r2.neighbor_seq(&name("/r1")), Some((100, 1)));
    }

    #[test]
    fn duplicate_sync_does_not_queue_a_second_fetch() {
        let r1 = fresh("/r1", 100);
        let r2 = fresh("/r2", 200);
        r1.publish_next();
        let wire = r1.build_sync_interest(SyncKind::Active).unwrap();

        let first = r2
            .process_sync_interest(&wire, FaceId(7), SyncKind::Active)
            .unwrap();
        let second = r2
            .process_sync_interest(&wire, FaceId(7), SyncKind::Active)
            .unwrap();

        assert_eq!(first.fetches.len(), 1);
        assert!(second.fetches.is_empty(), "a fetch is already queued");
        // Face binding stable across identical syncs.
        assert!(second.face_changes.is_empty());
    }

    /// A fetch takes the newest seq, a failed one is queued again by the
    /// neighbour's next sync, and an applied one is not fetched again.
    #[test]
    fn neighbour_advertisement_is_fetched_until_applied() {
        let r1 = fresh("/r1", 100);
        let r2 = fresh("/r2", 200);
        let sync = |r1: &DvSync| {
            r2.process_sync_interest(
                &r1.build_sync_interest(SyncKind::Active).unwrap(),
                FaceId(7),
                SyncKind::Active,
            )
            .unwrap()
            .fetches
        };
        assert_eq!(sync(&r1).len(), 1);
        // r1 changes again before the fetch starts: still one fetch, of seq 2.
        r1.publish_next();
        r1.publish_next();
        assert!(sync(&r1).is_empty(), "already queued");
        let fetch = r2.start_fetch(&name("/r1")).expect("not applied");
        assert_eq!((fetch.boot, fetch.seq), (100, 2));

        // The fetch failed: the same sync queues it again.
        assert_eq!(sync(&r1).len(), 1);
        let fetch = r2.start_fetch(&name("/r1")).expect("not applied");
        r2.mark_fetched(&fetch);
        assert!(sync(&r1).is_empty(), "applied");
        assert!(r2.start_fetch(&name("/r1")).is_none());

        // A forgotten neighbour is fetched again at the same seq: its
        // routes were dropped with it.
        r2.forget_neighbor(&name("/r1"));
        assert_eq!(sync(&r1).len(), 1);
    }

    #[test]
    fn passive_does_not_overwrite_active() {
        let r2 = fresh("/r2", 200);
        let r1 = fresh("/r1", 100);
        r1.publish_next();
        let active_wire = r1.build_sync_interest(SyncKind::Active).unwrap();
        let passive_wire = r1.build_sync_interest(SyncKind::Passive).unwrap();

        // Active sync from r1 on face 7 — r2 binds r1 to face 7 (active).
        let _ = r2
            .process_sync_interest(&active_wire, FaceId(7), SyncKind::Active)
            .unwrap();
        assert_eq!(r2.neighbor_face(&name("/r1")), Some((FaceId(7), true)));

        // Passive sync from r1 on face 9 — should NOT overwrite, per
        // SPEC.md §4 (active wins over passive). r2's binding stays
        // at (face 7, active).
        let receipt = r2
            .process_sync_interest(&passive_wire, FaceId(9), SyncKind::Passive)
            .unwrap();
        assert!(
            receipt.face_changes.is_empty(),
            "passive must not displace active",
        );
        assert_eq!(r2.neighbor_face(&name("/r1")), Some((FaceId(7), true)));
    }

    #[test]
    fn active_overwrites_passive() {
        let r2 = fresh("/r2", 200);
        let r1 = fresh("/r1", 100);
        r1.publish_next();
        let passive_wire = r1.build_sync_interest(SyncKind::Passive).unwrap();
        r1.publish_next();
        let active_wire = r1.build_sync_interest(SyncKind::Active).unwrap();

        // First, passive bind on face 9.
        let _ = r2
            .process_sync_interest(&passive_wire, FaceId(9), SyncKind::Passive)
            .unwrap();
        assert_eq!(r2.neighbor_face(&name("/r1")), Some((FaceId(9), false)));

        // Now a newer active sync on face 7 — should win.
        let receipt = r2
            .process_sync_interest(&active_wire, FaceId(7), SyncKind::Active)
            .unwrap();
        assert_eq!(receipt.face_changes.len(), 1);
        assert_eq!(receipt.face_changes[0].old_face, Some(FaceId(9)));
        assert_eq!(receipt.face_changes[0].new_face, FaceId(7));
        assert!(receipt.face_changes[0].now_active);
        assert_eq!(r2.neighbor_face(&name("/r1")), Some((FaceId(7), true)));
    }

    #[test]
    fn passive_face_change_tracked() {
        let r2 = fresh("/r2", 200);
        let r1 = fresh("/r1", 100);
        r1.publish_next();
        let passive_wire = r1.build_sync_interest(SyncKind::Passive).unwrap();

        let _ = r2
            .process_sync_interest(&passive_wire, FaceId(9), SyncKind::Passive)
            .unwrap();
        // A newer one on a different passive face — face_change emitted.
        r1.publish_next();
        let passive_wire = r1.build_sync_interest(SyncKind::Passive).unwrap();
        let receipt = r2
            .process_sync_interest(&passive_wire, FaceId(10), SyncKind::Passive)
            .unwrap();
        assert_eq!(receipt.face_changes.len(), 1);
        assert_eq!(receipt.face_changes[0].old_face, Some(FaceId(9)));
        assert_eq!(receipt.face_changes[0].new_face, FaceId(10));
        assert!(!receipt.face_changes[0].now_active);
    }

    #[test]
    fn dead_neighbors_empty_with_no_bindings() {
        let s = fresh("/me", 100);
        assert!(
            s.dead_neighbors(Instant::now(), Duration::from_secs(60))
                .is_empty()
        );
    }

    #[test]
    fn dead_neighbors_excludes_recently_seen() {
        // After receiving a sync, the neighbour is bound with last_seen
        // ≈ now. With a 60s dead-interval, it should NOT be reported as dead.
        let s = fresh("/me", 100);
        let peer = fresh("/r2", 200);
        peer.publish_next();
        let wire = peer.build_sync_interest(SyncKind::Active).unwrap();
        s.process_sync_interest(&wire, FaceId(7), SyncKind::Active)
            .unwrap();
        let now = Instant::now();
        let dead = s.dead_neighbors(now, Duration::from_secs(60));
        assert!(dead.is_empty(), "freshly-seen neighbour must not be dead");
    }

    #[test]
    fn dead_neighbors_reports_stale_bindings() {
        // Use a near-zero dead_interval so the bound neighbour is
        // immediately considered dead.
        let s = fresh("/me", 100);
        let peer = fresh("/r2", 200);
        peer.publish_next();
        let wire = peer.build_sync_interest(SyncKind::Active).unwrap();
        s.process_sync_interest(&wire, FaceId(7), SyncKind::Active)
            .unwrap();
        // Advance "now" beyond the dead interval (use a duration
        // smaller than the time since the bind, then check "future"
        // now).
        std::thread::sleep(Duration::from_millis(5));
        let now = Instant::now();
        let dead = s.dead_neighbors(now, Duration::from_millis(1));
        assert_eq!(dead, vec![name("/r2")]);
    }

    #[test]
    fn forget_neighbor_drops_all_that_is_known_of_it() {
        let s = fresh("/me", 100);
        let peer = fresh("/r2", 200);
        peer.publish_next();
        let wire = peer.build_sync_interest(SyncKind::Active).unwrap();
        s.process_sync_interest(&wire, FaceId(7), SyncKind::Active)
            .unwrap();
        assert_eq!(s.neighbor_face(&name("/r2")), Some((FaceId(7), true)));

        s.forget_neighbor(&name("/r2"));
        assert_eq!(s.neighbor_face(&name("/r2")), None);
        assert_eq!(s.neighbor_seq(&name("/r2")), None);
    }

    #[test]
    fn rebinding_face_resets_last_seen() {
        // Two syncs from the same neighbour separated in time —
        // dead_neighbors using the LATER bind time should not flag
        // them, because update_face refreshes last_seen.
        let s = fresh("/me", 100);
        let peer = fresh("/r2", 200);
        peer.publish_next();
        let wire1 = peer.build_sync_interest(SyncKind::Active).unwrap();
        s.process_sync_interest(&wire1, FaceId(7), SyncKind::Active)
            .unwrap();
        std::thread::sleep(Duration::from_millis(3));
        // Same neighbour, same face, no seq change (treated as keepalive).
        s.process_sync_interest(&wire1, FaceId(7), SyncKind::Active)
            .unwrap();
        // 1ms dead-interval from now should still exclude the
        // neighbour because last_seen was just refreshed.
        let dead = s.dead_neighbors(Instant::now(), Duration::from_millis(50));
        assert!(dead.is_empty(), "keepalive must reset last_seen");
    }

    #[test]
    fn rejects_interest_without_app_param() {
        let r2 = fresh("/r2", 200);
        // Build a bare Interest with no AppParam.
        let interest_wire = InterestBuilder::new(name("/ndn/x")).build();
        let err = r2
            .process_sync_interest(&interest_wire, FaceId(1), SyncKind::Active)
            .unwrap_err();
        assert_eq!(err, DvSyncError::MissingAppParam);
    }

    #[test]
    fn rejects_malformed_app_param_data() {
        let r2 = fresh("/r2", 200);
        // Interest with AppParam that's NOT a valid Data packet.
        let interest_wire = InterestBuilder::new(name("/ndn/x"))
            .app_parameters(vec![0x00, 0x01, 0x02])
            .build();
        let err = r2
            .process_sync_interest(&interest_wire, FaceId(1), SyncKind::Active)
            .unwrap_err();
        assert_eq!(err, DvSyncError::DataDecode);
    }

    #[test]
    fn self_reflection_is_ignored_for_face_tracking() {
        let r1 = fresh("/r1", 100);
        r1.publish_next();
        // r1 receives its own sync (could happen with a multicast loop
        // mis-configuration). Should NOT bind a face for self.
        let wire = r1.build_sync_interest(SyncKind::Active).unwrap();
        let taken = r1.process_sync_interest(&wire, FaceId(5), SyncKind::Active);
        assert_eq!(taken.unwrap_err(), DvSyncError::Own);
        assert_eq!(r1.neighbor_face(&name("/r1")), None);
    }
}
