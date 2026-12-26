//! ndn-dv Prefix Sync wire layer — canonical SVS over the global
//! Prefix Sync group, per SPEC.md §2 and §4 *Prefix Sync*.
//!
//! Differs from [`super::sync::DvSync`] (local-variant Advertisement
//! Sync) in two ways: outgoing state vectors are canonical
//! (self + every tracked neighbour, not self-only), and names live
//! under `/<network>/32=DV/32=PFS/...` instead of `/localhop`.
//!
//! Names (SPEC.md §2):
//!
//! ```text
//! Sync group prefix  = /<network>/32=DV/32=PFS/32=svs
//! Prefix Data prefix = /<network>/32=DV/32=PFS/<router>
//! Prefix Data name   = /<network>/32=DV/32=PFS/<router>/t=<boot>/seq=<seq>/v=0
//! ```
//!
//! A state vector says where *other* routers are. Its signer is trusted with
//! its own word only, so a number counts, and is passed on, once the Prefix
//! Data it names came from the router itself ([`DvPfxSync::mark_fetched`]).
//!
//! Pure wire layer. I/O lives in [`super::protocol`]; PrefixOpList
//! codec in [`super::tlv`]; table state in [`super::prefix`].

use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, NameComponent, tlv_type};
use ndn_sync::{NeighborAdvance, StateEntry, SvsLocal, SvsLocalError, decode_svs_data};

use crate::protocols::dv::fetches::{Hearsay, known, refuse_far_ahead};
use crate::protocols::dv::signing::DvTrustHandle;

const KW_DV: &[u8] = b"DV";
const KW_PFS: &[u8] = b"PFS";
const KW_SVS: &[u8] = b"svs";
/// The SVS version ending the name of its Sync Data.
const SVS_VERSION: u64 = 3;

#[derive(Debug, PartialEq, Eq)]
pub enum DvPfxSyncError {
    InterestDecode,
    /// ndn-dv Pfx Sync always carries a Data packet in AppParam
    /// (matches `DvSync`'s pattern).
    MissingAppParam,
    DataDecode,
    Svs(SvsLocalError),
    /// Well-formed, but not to be believed; why. It changed nothing.
    Refused(String),
}

impl From<SvsLocalError> for DvPfxSyncError {
    fn from(err: SvsLocalError) -> Self {
        DvPfxSyncError::Svs(err)
    }
}

impl std::fmt::Display for DvPfxSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DvPfxSyncError::InterestDecode => write!(f, "Pfx Sync Interest decode failed"),
            DvPfxSyncError::MissingAppParam => {
                write!(
                    f,
                    "Pfx Sync Interest missing AppParam (Data-in-AppParam required)"
                )
            }
            DvPfxSyncError::DataDecode => {
                write!(f, "Pfx Sync Interest AppParam is not a valid Data")
            }
            DvPfxSyncError::Svs(e) => write!(f, "Pfx Sync state-vector codec: {e}"),
            DvPfxSyncError::Refused(why) => write!(f, "refused: {why}"),
        }
    }
}

impl std::error::Error for DvPfxSyncError {}

/// Owns an [`SvsLocal`] in canonical mode (multi-peer state vector)
/// and provides name builders. Pure state + codec; no I/O.
pub struct DvPfxSync {
    network: Name,
    router: Name,
    /// The other routers at the numbers whose Prefix Data is applied.
    svs: SvsLocal,
    trust: DvTrustHandle,
    /// The numbers they are said to be at.
    hearsay: Hearsay,
}

impl DvPfxSync {
    pub fn with_trust(network: Name, router: Name, boot: u64, trust: DvTrustHandle) -> Self {
        Self {
            network,
            router: router.clone(),
            svs: SvsLocal::new(router, boot),
            trust,
            hearsay: Hearsay::default(),
        }
    }

    /// Queue a fetch for every router said to be ahead of its applied Prefix
    /// Data and with none queued: newly advanced routers, and routers whose
    /// fetch failed (e.g. no route to them yet) — retried on the next Pfx
    /// Sync Interest rather than at that router's next change. Returns the
    /// routers newly queued; [`Self::next_fetch`] says which is next.
    pub fn queue_unfetched(&self) -> Vec<Name> {
        self.hearsay.queue_all(&self.svs)
    }

    /// The `reachable` router whose queued fetch to start now.
    pub fn next_fetch(&self, reachable: impl Fn(&Name) -> bool) -> Option<Name> {
        self.hearsay.next(&self.svs, reachable)
    }

    /// Take `router`'s queued fetch: a state it is said to be at and whose
    /// Prefix Data is not applied. Until one succeeds, each start takes the
    /// word of another member.
    pub fn start_fetch(&self, router: &Name) -> Option<NeighborAdvance> {
        self.hearsay.start(&self.svs, router)
    }

    /// Record that `adv`'s Prefix Data was fetched and applied: that number
    /// counts from now on, and is passed on.
    pub fn mark_fetched(&self, adv: &NeighborAdvance) {
        self.svs.apply_entry(&StateEntry {
            name: adv.name.clone(),
            boot: adv.boot,
            seq: adv.seq,
        });
    }

    /// After a fetch of `router`'s Prefix Data failed: whether another is
    /// queued at once, of a state not tried yet.
    pub fn queue_untried(&self, router: &Name) -> bool {
        self.hearsay.queue_untried(&self.svs, router)
    }

    /// Forget the numbers of the routers not `reachable`: one that comes
    /// back with its clock gone back starts anew.
    pub fn forget_unless(&self, reachable: impl Fn(&Name) -> bool) {
        for router in self.svs.neighbors() {
            if !reachable(&router.name) {
                self.svs.forget(&router.name);
            }
        }
    }

    /// Pluggable trust policy.
    pub fn trust(&self) -> &DvTrustHandle {
        &self.trust
    }

    /// This router's name.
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

    /// Call when the local prefix table changes (via
    /// `PrefixTable::announce_local` / `withdraw_local`).
    pub fn advance_seq(&self) -> u64 {
        self.svs.advance_seq()
    }

    /// The state of `name` whose Prefix Data is applied.
    pub fn neighbor_seq(&self, name: &Name) -> Option<(u64, u64)> {
        known(&self.svs, name)
    }

    /// `/<network>/32=DV/32=PFS/32=svs` — canonical-SVS Sync Interest
    /// target; FIB routing fans Interests out network-wide.
    pub fn sync_group_prefix(&self) -> Name {
        Self::group_prefix(&self.network)
            .append_component(NameComponent::keyword(Bytes::from_static(KW_SVS)))
    }

    /// `/<network>/32=DV/32=PFS`, over every router's Prefix Data.
    pub fn group_prefix(network: &Name) -> Name {
        network
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(KW_DV)))
            .append_component(NameComponent::keyword(Bytes::from_static(KW_PFS)))
    }

    /// `/<network>/32=DV/32=PFS/<router>` — FIB-registration prefix
    /// for our Prefix Data; peer fetches of any
    /// `t=<boot>/seq=<seq>/v=0` variant arrive at our producer.
    pub fn prefix_data_prefix(&self) -> Name {
        Self::peer_prefix_data_prefix(&self.network, &self.router)
    }

    pub fn peer_prefix_data_prefix(network: &Name, peer: &Name) -> Name {
        let mut name = Self::group_prefix(network);
        for c in peer.components() {
            name = name.append_component(c.clone());
        }
        name
    }

    /// `/<network>/32=DV/32=PFS/<router>/t=<boot>/seq=<seq>/v=0`.
    pub fn prefix_data_name(&self, boot: u64, seq: u64) -> Name {
        Self::peer_prefix_data_name(&self.network, &self.router, boot, seq)
    }

    pub fn peer_prefix_data_name(network: &Name, peer: &Name, boot: u64, seq: u64) -> Name {
        let mut name = Self::peer_prefix_data_prefix(network, peer);
        name = name
            .append_component(NameComponent::timestamp(boot))
            .append_component(NameComponent::sequence_num(seq))
            .append_component(NameComponent::version(0));
        name
    }

    /// `/<network>/32=DV/32=PFS/<router>/t=<boot>/32=svs/v=3` — name of the
    /// Data carried inside a Pfx Sync Interest's AppParam
    /// (`ndnd/std/sync/svs_alo.go` `SyncDataName`), as the reference's
    /// schema lets a router sign it.
    pub fn peer_sync_data_name(network: &Name, peer: &Name, boot: u64) -> Name {
        Self::peer_prefix_data_prefix(network, peer)
            .append_timestamp(boot)
            .append_component(NameComponent::keyword(Bytes::from_static(KW_SVS)))
            .append_version(SVS_VERSION)
    }

    /// The router a Pfx Sync Interest's Data is from: the generic components
    /// between the group's prefix and the typed ones ending its name.
    fn sender(&self, data_name: &Name) -> Option<Name> {
        let group = Self::group_prefix(&self.network);
        if !data_name.has_prefix(&group) {
            return None;
        }
        let rest = &data_name.components()[group.len()..];
        let len = rest
            .iter()
            .position(|c| c.typ != tlv_type::NAME_COMPONENT)
            .filter(|&len| len > 0)?;
        Some(Name::from_components(rest[..len].iter().cloned()))
    }

    /// Carries the full canonical state vector: self and every router whose
    /// Prefix Data is applied. Caller sends fire-and-forget; SVS expects no
    /// Data reply. `None` when it could not be signed.
    pub fn build_sync_interest(&self) -> Option<Bytes> {
        let sv_bytes = self.svs.encode_full_state_vector();
        let name = Self::peer_sync_data_name(&self.network, &self.router, self.boot());
        let inner_data = self
            .trust
            .sign(DataBuilder::new(name, &sv_bytes).freshness(Duration::ZERO))?;

        Some(
            InterestBuilder::new(self.sync_group_prefix())
                .lifetime(Duration::from_millis(1000))
                // Pfx Sync is network-wide; no HopLimit (Adv Sync's
                // one-hop scope sets HopLimit=2).
                .app_parameters(inner_data.to_vec())
                .build(),
        )
    }

    /// Parse an incoming Pfx Sync Interest from raw wire bytes and note what
    /// it says of the other routers: see [`Self::queue_unfetched`].
    pub fn process_sync_interest(&self, interest_bytes: &Bytes) -> Result<(), DvPfxSyncError> {
        let interest =
            Interest::decode(interest_bytes.clone()).map_err(|_| DvPfxSyncError::InterestDecode)?;
        let app_param = interest
            .app_parameters()
            .cloned()
            .ok_or(DvPfxSyncError::MissingAppParam)?;
        self.process_sync_app_param(&app_param)
    }

    /// Like [`Self::process_sync_interest`] but takes AppParam bytes
    /// directly — useful when the caller already holds the parsed
    /// Interest.
    pub fn process_sync_app_param(&self, app_param: &Bytes) -> Result<(), DvPfxSyncError> {
        let data = Data::decode(app_param.clone()).map_err(|_| DvPfxSyncError::DataDecode)?;
        let sender = self.sender(&data.name).ok_or_else(|| {
            DvPfxSyncError::Refused(format!("{} is no router's Prefix Sync Data", data.name))
        })?;
        // Its own comes back from a neighbour that forwards it.
        if sender == self.router {
            return Ok(());
        }
        self.trust
            .check(&data, &sender)
            .map_err(DvPfxSyncError::Refused)?;
        let content = data.content().cloned().unwrap_or_default();
        let mut entries = decode_svs_data(&content)?;
        refuse_far_ahead(&entries).map_err(DvPfxSyncError::Refused)?;
        // Of a router no trusted key speaks for nothing could be verified.
        entries.retain(|e| e.name != self.router && self.trust.knows(&e.name));
        self.hearsay.note(&sender, &entries);
        Ok(())
    }
}

#[cfg(test)]
impl DvPfxSync {
    /// Verifies nothing.
    pub(crate) fn new(network: Name, router: Name, boot: u64) -> Self {
        let trust = crate::protocols::dv::signing::DvTrust::insecure(None);
        Self::with_trust(network, router, boot, trust.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn name(s: &str) -> Name {
        Name::from_str(s).expect("valid name")
    }

    fn fresh(router: &str, boot: u64) -> DvPfxSync {
        DvPfxSync::new(name("/ndn"), name(router), boot)
    }

    #[test]
    fn sync_group_prefix_matches_spec() {
        let pfx = fresh("/r1", 100);
        let p = pfx.sync_group_prefix();
        // /ndn/32=DV/32=PFS/32=svs
        assert_eq!(p.len(), 4);
        assert_eq!(p.components()[0].value.as_ref(), b"ndn");
        assert_eq!(p.components()[1].value.as_ref(), b"DV");
        assert_eq!(p.components()[2].value.as_ref(), b"PFS");
        assert_eq!(p.components()[3].value.as_ref(), b"svs");
        for &i in &[1, 2, 3] {
            assert_eq!(
                p.components()[i].typ,
                0x20,
                "components 1-3 must be keyword type 0x20",
            );
        }
    }

    #[test]
    fn prefix_data_prefix_matches_spec() {
        let pfx = fresh("/r1", 100);
        let p = pfx.prefix_data_prefix();
        // /ndn/32=DV/32=PFS/r1
        assert_eq!(p.len(), 4);
        assert_eq!(p.components()[0].value.as_ref(), b"ndn");
        assert_eq!(p.components()[1].value.as_ref(), b"DV");
        assert_eq!(p.components()[2].value.as_ref(), b"PFS");
        assert_eq!(p.components()[3].value.as_ref(), b"r1");
        assert_eq!(p.components()[3].typ, tlv_type::NAME_COMPONENT);
    }

    #[test]
    fn prefix_data_name_matches_spec() {
        let pfx = fresh("/r1", 100);
        let n = pfx.prefix_data_name(12345, 7);
        // /ndn/32=DV/32=PFS/r1/t=12345/seq=7/v=0
        assert_eq!(n.len(), 7);
        let comps = n.components();
        assert_eq!(comps[3].value.as_ref(), b"r1");
        // Timestamp = type 0x38, Sequence = type 0x3A, Version = type 0x36.
        assert_eq!(comps[4].typ, 0x38);
        assert_eq!(comps[5].typ, 0x3A);
        assert_eq!(comps[6].typ, 0x36);
        // Version component value is 0.
        let v = &comps[6].value;
        assert!(v.iter().all(|&b| b == 0), "version=0 expected, got {v:?}");
    }

    #[test]
    fn peer_prefix_data_name_uses_supplied_peer() {
        let n = DvPfxSync::peer_prefix_data_name(&name("/ndn"), &name("/other"), 1, 2);
        assert_eq!(n.components()[3].value.as_ref(), b"other");
    }

    #[test]
    fn build_sync_interest_is_valid_with_no_hop_limit() {
        let pfx = fresh("/r1", 100);
        pfx.advance_seq();
        let wire = pfx.build_sync_interest().unwrap();
        let interest = Interest::decode(wire).expect("valid Interest");
        // Sync group prefix + ParametersSha256DigestComponent appended.
        let comps = interest.name.components();
        assert_eq!(comps.len(), 5);
        assert_eq!(comps[3].value.as_ref(), b"svs");
        // Pfx Sync has no HopLimit (network-wide propagation).
        assert_eq!(interest.hop_limit(), None);
        assert!(interest.app_parameters().is_some());
    }

    /// A failed Prefix Data fetch is not lost: the router stays unfetched and
    /// is queued again on the next Pfx Sync Interest — once, however many
    /// arrive — until its Prefix Data is applied.
    #[test]
    fn failed_fetch_is_queued_again_on_the_next_sync() {
        let r1 = fresh("/r1", 100);
        let r2 = fresh("/r2", 200);
        r1.advance_seq();
        let wire = r1.build_sync_interest().unwrap();

        r2.process_sync_interest(&wire).unwrap();
        let queued = r2.queue_unfetched();
        assert_eq!(queued.len(), 1);
        r2.process_sync_interest(&wire).unwrap();
        assert!(r2.queue_unfetched().is_empty(), "already queued");

        // The fetch is taken and fails (nothing marks it fetched).
        let adv = r2.start_fetch(&name("/r1")).expect("unfetched");
        assert_eq!((adv.boot, adv.seq), (100, 1));
        // The same, unchanged state vector arrives again → retried.
        r2.process_sync_interest(&wire).unwrap();
        assert_eq!(r2.queue_unfetched().len(), 1);

        let adv = r2.start_fetch(&name("/r1")).expect("unfetched");
        r2.mark_fetched(&adv);
        r2.process_sync_interest(&wire).unwrap();
        assert!(r2.queue_unfetched().is_empty(), "applied");
        assert!(r2.start_fetch(&name("/r1")).is_none());
    }

    #[test]
    fn build_sync_interest_carries_full_state_vector() {
        // Self + two peers whose Prefix Data is applied should all appear in
        // the state vector inside the AppParam Data.
        let pfx = fresh("/r1", 100);
        pfx.advance_seq();
        let peer_a = fresh("/peer-a", 200);
        let peer_b = fresh("/peer-b", 300);
        for peer in [&peer_a, &peer_b] {
            peer.advance_seq();
            pfx.process_sync_interest(&peer.build_sync_interest().unwrap())
                .unwrap();
            let fetch = pfx.start_fetch(peer.router_name()).unwrap();
            pfx.mark_fetched(&fetch);
        }

        let wire = pfx.build_sync_interest().unwrap();
        let interest = Interest::decode(wire).unwrap();
        let app_param = interest.app_parameters().unwrap().clone();
        let data = Data::decode(app_param).unwrap();
        let content = data.content().cloned().unwrap_or_default();
        let entries = decode_svs_data(&content).unwrap();
        // Self + 2 peers = 3 entries.
        assert_eq!(entries.len(), 3);
        let names: Vec<&Name> = entries.iter().map(|e| &e.name).collect();
        assert!(names.iter().any(|n| **n == name("/r1")));
        assert!(names.iter().any(|n| **n == name("/peer-a")));
        assert!(names.iter().any(|n| **n == name("/peer-b")));
    }

    #[test]
    fn two_routers_converge_on_each_other_seq() {
        let r1 = fresh("/r1", 100);
        let r2 = fresh("/r2", 200);
        r1.advance_seq();
        r2.process_sync_interest(&r1.build_sync_interest().unwrap())
            .unwrap();
        assert_eq!(r2.queue_unfetched(), [name("/r1")]);
        assert_eq!(r2.neighbor_seq(&name("/r1")), None, "not fetched yet");
        let fetch = r2.start_fetch(&name("/r1")).unwrap();
        r2.mark_fetched(&fetch);
        assert_eq!(r2.neighbor_seq(&name("/r1")), Some((100, 1)));
    }

    /// The members lag behind each other: a fetch of what one said that
    /// fails is followed at once by one of what another said, and only once
    /// each.
    #[test]
    fn a_failed_fetch_tries_what_the_others_said_at_once() {
        let (r1, r2) = (fresh("/r1", 1), fresh("/r2", 2));
        let c = name("/c");
        for (seq, by) in [(5, &r2), (6, &fresh("/r3", 3))] {
            by.mark_fetched(&NeighborAdvance {
                name: c.clone(),
                boot: 9,
                seq,
            });
            r1.process_sync_interest(&by.build_sync_interest().unwrap())
                .unwrap();
        }
        assert!(r1.queue_unfetched().contains(&c));
        assert_eq!(r1.start_fetch(&c).unwrap().seq, 6, "the newest first");
        assert!(r1.queue_untried(&c));
        assert!(!r1.queue_untried(&c), "queued once");
        assert_eq!(r1.start_fetch(&c).unwrap().seq, 5);
        assert!(!r1.queue_untried(&c), "all were tried");
    }

    /// A router restarted with its clock gone back is taken anew once it was
    /// out of reach; an unchanged one stays known.
    #[test]
    fn a_router_out_of_reach_starts_anew() {
        let (r1, r2, r3) = (fresh("/r1", 1), fresh("/r2", 200), fresh("/r3", 300));
        for peer in [&r2, &r3] {
            r1.process_sync_interest(&peer.build_sync_interest().unwrap())
                .unwrap();
            let fetch = r1.start_fetch(peer.router_name()).unwrap();
            r1.mark_fetched(&fetch);
        }
        r1.queue_unfetched();
        let restarted = fresh("/r2", 150);
        let wire = restarted.build_sync_interest().unwrap();
        r1.process_sync_interest(&wire).unwrap();
        assert!(r1.queue_unfetched().is_empty(), "older than what is known");

        r1.forget_unless(|router| *router != name("/r2"));
        assert_eq!(r1.neighbor_seq(&name("/r3")), Some((300, 0)));
        assert_eq!(r1.queue_unfetched(), [name("/r2")]);
        assert_eq!(r1.start_fetch(&name("/r2")).unwrap().boot, 150);
    }

    /// The router is what stands before the typed components, whatever they
    /// are.
    #[test]
    fn a_sync_interest_names_its_sender() {
        let r1 = fresh("/ndn/r1", 100);
        let ours = DvPfxSync::peer_sync_data_name(&name("/ndn"), &name("/ndn/r2"), 7);
        assert_eq!(ours, name("/ndn/32=DV/32=PFS/ndn/r2/t=7/32=svs/v=3"));
        assert_eq!(r1.sender(&ours), Some(name("/ndn/r2")));
        for nobody in [
            "/ndn/32=DV/32=PFS/32=svs",
            "/ndn/32=DV/32=PFS/ndn/r2",
            "/other/32=DV/32=PFS/ndn/r2/t=7/32=svs/v=3",
        ] {
            assert_eq!(r1.sender(&name(nobody)), None, "{nobody}");
        }
    }

    #[test]
    fn rejects_interest_without_app_param() {
        let pfx = fresh("/r2", 200);
        let interest_wire = InterestBuilder::new(name("/ndn/x")).build();
        let err = pfx.process_sync_interest(&interest_wire).unwrap_err();
        assert_eq!(err, DvPfxSyncError::MissingAppParam);
    }

    #[test]
    fn rejects_malformed_app_param() {
        let pfx = fresh("/r2", 200);
        let interest_wire = InterestBuilder::new(name("/ndn/x"))
            .app_parameters(vec![0x00, 0x01, 0x02])
            .build();
        let err = pfx.process_sync_interest(&interest_wire).unwrap_err();
        assert_eq!(err, DvPfxSyncError::DataDecode);
    }
}
