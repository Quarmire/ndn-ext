//! Introductions over links: a stranger's link that carries only an
//! introduction, and dialling a device by its key from a code's link hint
//! (`ndn-rs/docs/specs/ndn-link.md` §14, invite.md).
//!
//! An inviter's host gives its links what its introductions serve
//! ([`Links::set_introductions`], an [`Introductions`]); a device it knows
//! nothing of — no certificate of a namespace it holds, no peer entry
//! expecting its key — is then admitted on an **introduction link** instead
//! of being refused, but only while an offer is open: a link that carries
//! the Interests of the one exchange (the offer's record and the ask) and
//! their answers, nothing else, rate-limited and held in the same slots as
//! enrollment links.
//!
//! A joiner dials the inviter by the key and addresses its code carries
//! ([`Links::dial_by_key`]): every address is tried at once, the handshake
//! succeeds only with the device holding the key, and the first that does
//! becomes the link. Until the joiner's host holds the inviter's namespace
//! the link carries only the routes it was dialled for (an introduction's
//! prefixes), never the names the code claims for the device; once it does
//! the link is made again, so the inviter admits it by its certificate (a
//! full link) and it gets the routes of the identity it proved.
//!
//! A short code carries no key: its first contact is one address, dialled by
//! [`Links::dial_first`] with no key to expect. Whoever answers there is
//! linked by the key it proves, on the same terms (only the routes it was
//! dialled for, until it shows a certificate this device holds), but is sent
//! an empty hello: no certificate and no membership. The key is returned for
//! the join to name the link by, and the peer added for the host to take it
//! down by ([`FirstContact`]).
//!
//! Once this device holds the namespace of the device a first contact was
//! dialled for, the party is judged again by the hello it sent
//! ([`Links::relink_identified`]): the device dialled itself is linked again
//! with this device's full hello; a relay of that namespace (another device of
//! it, a person's Hub) stays a first contact, its hello empty on both sides,
//! and carries that namespace's public key material besides; a party that
//! shows no device of it is taken down, shown nothing more.
//!
//! What a link dialled from a code carries while its party has shown no
//! certificate is bounded in both directions ([`Links::dial_by_key`],
//! `dial_first`): answers under the routes it was dialled for and Interests
//! only for this device's own names come in, nothing else. A party that still
//! shows no certificate once this device holds the namespace of the device
//! the code claimed is refused, not admitted again.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ndn_face_quic::{
    ChannelBinding, CloseReason, KeyFingerprint, LinkError, LinkHandle, LinkHello, PeerKey,
};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
use ndn_transport::FaceId;
use parking_lot::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::task::JoinSet;

use crate::admission::{Admitted, Enrollment, Refusal};
use crate::candidates::{Candidate, CandidateKind, best_first, interfaces};
use crate::host::PathCandidate;
use crate::links::{Links, Origin, dial_loop, link_exists};
use crate::peer::{PeerId, PeerSpec};
use crate::policy::CANDIDATES_MAX;

/// The hello a first contact's party sent, as it was judged: kept so the party
/// is judged again once this device holds the namespace it was dialled for.
#[derive(Clone)]
pub(crate) struct PartyHello {
    pub(crate) key: PeerKey,
    pub(crate) hello: LinkHello,
    pub(crate) channel: ChannelBinding,
}

/// What this device keeps of a first contact ([`Links::dial_first`]) while it
/// is one.
#[derive(Clone, Default)]
pub(crate) struct FirstContactState {
    /// The hello its party sent on the link last made, `None` before the
    /// first.
    pub(crate) hello: Option<PartyHello>,
    /// The namespace this first contact reached a relay of, once its party
    /// proved, against that namespace held here, a device of it other than
    /// the one dialled: its link then carries the namespace's public key
    /// material besides its routes (read at every packet, so the link is
    /// widened in place). Never unset: a party that no longer proves a
    /// device of it is taken down.
    pub(crate) relay_of: Arc<OnceLock<Name>>,
}

/// What a first contact's party proved, judged by the hello it sent against
/// the namespace of the device dialled, held here.
enum Proved {
    /// The very device dialled.
    Dialled,
    /// Another device of the namespace: its relay.
    Relay(Name),
    /// No device of it, and why.
    Nothing(Name, String),
}

/// What [`Links::dial_first`] reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstContact {
    /// The fingerprint of the key the party's handshake proved.
    pub key: KeyFingerprint,
    /// The peer the dial added: [`Links::remove_peer`] takes it and its link
    /// down, whatever the link became (identified or not). `None` when a link
    /// to that key was up already: the dial added nothing, and that link is
    /// not its own to take down.
    pub added: Option<PeerId>,
}

/// What a device's introductions serve over a link a stranger dialled
/// (ndn-link §8.6): the host gives it to [`Links::set_introductions`]. For a
/// device with `ndn-invite` it is `ndn_invite::Surface`.
pub trait Introductions: Send + Sync {
    /// Whether an offer is open: a stranger's introduction link is worth
    /// taking now. With none, a stranger is refused as any other.
    fn open(&self) -> bool;

    /// Whether an Interest for `name` may cross an introduction link: the
    /// names of the one exchange an open offer needs, no other name the
    /// device serves.
    fn carries(&self, name: &Name) -> bool;

    /// Whether a packet named `name` may cross the link of a person a grant
    /// admitted to `folder` ([`Grant::folder`](crate::Grant::folder)): the
    /// names of the folder's collections, as the layer above names them, and
    /// the few of its own that reach them, among them the roots of the other
    /// writers the folder's members record lists. It is asked **at every
    /// packet** and answers from the record in force then: a writer the
    /// record dropped is not carried from the next packet. The link layer
    /// adds the person's own devices, the namespaces' certificates and sync
    /// groups, and this surface's [`carries`](Introductions::carries); it
    /// carries no other name this device serves, so an unsealed collection
    /// outside the folder is not answered over a grant link. For a
    /// device with `ndn-invite` it is `Surface::grant_carries`.
    fn grant_carries(&self, folder: &Name, name: &Name) -> bool;

    /// Whether a packet named `name` may cross the departure link of a
    /// person let go by the members record whose log entry is `record`
    /// (ndn-link §8.8): the entry, its pieces and its cut manifests and
    /// nothing else. For a device with `ndn-invite` it is
    /// `Surface::departure_carries`.
    fn departure_carries(&self, record: &Name, name: &Name) -> bool;

    /// The namespaces of the other writers the members record in force for
    /// `folder` lists (the folder's own excluded): whose sync groups a grant
    /// link to a person admitted to `folder` routes (§8.7), so the person's
    /// device hears them through this one, and whose public names the link
    /// carries (§8.7), as the folder's own namespace's does. Read live, at
    /// every look. A device with no data layer lists none. For a device with
    /// `ndn-invite` it is `Surface::writer_namespaces`.
    fn writer_namespaces(&self, folder: &Name) -> Vec<Name> {
        let _ = folder;
        Vec::new()
    }

    /// Whether the peer of that link may **ask** for `name`, which
    /// [`grant_carries`](Introductions::grant_carries) carries: a collection
    /// (a folder `/<O>/32=pol/…`, ndn-rs join.md §6) lets a peer ask for fewer
    /// values than this device's own Interests may cross for. Asked at every
    /// packet, for a collection only. By default whatever is carried.
    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        self.grant_carries(folder, name)
    }

    /// Whether a link this device dialled by a code, or dials again, carries
    /// nothing while its key has no entry (ndn-link.md §8.10): so for
    /// collections, whose inviter is a stranger until the join is done and
    /// again once it is over. By default such a link carries everything. What
    /// one with an entry carries goes by the kinds of its entries, whatever
    /// this says.
    fn narrows_dialled(&self) -> bool {
        false
    }

    /// Whether Data named `name` is taken from a device of `person` over that
    /// link, beside what lies under the device's own name: for a collection
    /// only, whose peers answer for themselves (ndn-rs join.md §6). By default
    /// nothing.
    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        let _ = (folder, person, name);
        false
    }

    /// The sync group the data layer gives the space `folder` (the name its
    /// nodes announce and hear that space's notices under): a grant link to a
    /// person admitted to `folder` routes exactly this group over the link and
    /// carries exactly the names under it ([`Grant::folder`](crate::Grant::folder)),
    /// not the owner's other groups. `None` for a name that is no space of the
    /// data layer, and for a device with no data layer (the default): then no
    /// group of the folder is routed or carried beyond the namespaces' own.
    /// For a device with `ndn-invite` it is the group of `ndn-heap`
    /// (`ndn_heap::wire::sync_group_of`).
    fn sync_group(&self, folder: &Name) -> Option<Name> {
        let _ = folder;
        None
    }

    /// The name a **held copy** asks for: `original` when `name` is the data
    /// layer's `<holder>/32=held/<original>`, the ask a device makes of
    /// another that holds a packet (heap.md §13.5), among them a certificate
    /// of a member's chain. A grant link carries the held copy of a key or
    /// certificate name it carries plainly, and of no other name. `None` for
    /// any other name, and for a device with no data layer (the default).
    /// For a device with `ndn-invite` it is `ndn_heap::wire::parse_held_name`.
    fn held_original(&self, name: &Name) -> Option<Name> {
        let _ = name;
        None
    }

    /// The collections `person` shares with this device's: any admin's or
    /// member's device of theirs may link for them (ndn-rs join.md §6). The same
    /// allocation until it changes. None by default.
    #[cfg(feature = "collections")]
    fn shared_with(&self, person: &Name) -> Arc<[ndn_surface::Shared]> {
        let _ = person;
        Arc::default()
    }
}

/// The pairing codes a device running its namespace's CA makes (ndn-rs pairing.md §5): the
/// other condition, beside an open offer, under which it takes a stranger's first contact
/// (§8.6) and admits an enrollment link at its CA (§8.1). The host gives it to
/// [`Links::set_pairing_codes`]; for a host running `ndn_namespace::ca_host` it is the CA's
/// `Pairing`.
pub trait PairingCodes: Send + Sync {
    /// Whether a code of `ns`'s CA (`ns` equal to its namespace) is open now: neither used,
    /// withdrawn nor past its signed expiry.
    fn code_open_for(&self, ns: &Name) -> bool;

    /// Whether a recovery of `ns` made on this device lets its devices ask to be let in again
    /// now (ndn-rs ndncert-extensions.md §6.7): it admits an enrollment link at the CA as an open
    /// code does, to few places of its own (§8.4).
    fn asks_again_for(&self, ns: &Name) -> bool;

    /// Whether `name` is exactly the record name `<ns>/CA/32=hint/<T>` of a code the CA still
    /// lists, open or ended (used, expired, withdrawn) within its store's retention: a first
    /// contact may ask for these and nothing wider, so the signed record saying a code ended
    /// reaches its joiner. `T` derives one-way from the code's secret, so only a code holder
    /// can name it.
    fn lists_hint(&self, name: &Name) -> bool;

    /// Whether the CA lists any code ([`lists_hint`](Self::lists_hint)): the first-contact
    /// surface is open.
    fn any_listed(&self) -> bool;

    /// Every pairing request at `ns`'s CA (`ns` equal to its namespace) made from a code whose
    /// joiner named, in its challenge, the link key `peer` as its own: while it is pending
    /// (until the code's expiry) or decided and its decision still kept. A device that paired
    /// again holds several; the enrollment link of `peer` at the CA then carries what any of
    /// them allows ([`CodeRequest`]).
    fn code_requests_for(&self, ns: &Name, peer: &KeyFingerprint) -> Vec<CodeRequest>;
}

/// What a joiner whose request a code made still needs of the CA after the code was used
/// (ndn-link §8.1): its request's status and, unless it was denied, what its polls and its
/// certificate fetch reach ([`CodePoll`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRequest {
    /// `<ns>/CA/STATUS/<request id>`: the decision's name.
    pub status: Name,
    /// `None` once the request is denied: its status alone tells the joiner.
    pub poll: Option<CodePoll>,
}

/// The names a pending or approved code request's polls and certificate fetch use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodePoll {
    /// The requested key `<ns>/<role>/<device>/KEY/<id>`: its certificates are under it.
    pub key: Name,
    /// `<ns>/CA/NEW`: each poll of the request opens a fresh NDNCERT session, which the CA
    /// judges itself.
    pub new: Name,
    /// `<ns>/CA/CHALLENGE`: the prefix those sessions' challenge rounds are under.
    pub challenge: Name,
}

#[cfg(feature = "engine")]
impl PairingCodes for ndn_namespace::pair::ca::Pairing {
    fn code_open_for(&self, ns: &Name) -> bool {
        ndn_namespace::pair::ca::Pairing::code_open_for(self, ns)
    }

    fn asks_again_for(&self, ns: &Name) -> bool {
        ndn_namespace::pair::ca::Pairing::asks_again_for(self, ns)
    }

    fn lists_hint(&self, name: &Name) -> bool {
        ndn_namespace::pair::ca::Pairing::lists_hint(self, name)
    }

    fn any_listed(&self) -> bool {
        ndn_namespace::pair::ca::Pairing::any_listed(self)
    }

    fn code_requests_for(&self, ns: &Name, peer: &KeyFingerprint) -> Vec<CodeRequest> {
        ndn_namespace::pair::ca::Pairing::code_requests_for(self, ns, &peer.0)
            .into_iter()
            .map(|r| CodeRequest {
                status: r.status,
                poll: r.poll.map(|p| CodePoll {
                    key: p.key,
                    new: p.new,
                    challenge: p.challenge,
                }),
            })
            .collect()
    }
}

/// What the host serves now: the surface of the links, whatever it was when
/// each was made. With none, nothing is open and nothing carried.
#[derive(Default)]
pub(crate) struct Served {
    surface: RwLock<Option<Arc<dyn Introductions>>>,
    /// The last surface that was not of collections: what a link to the
    /// inviter of an old space carries for it, while collections are served
    /// too.
    #[cfg(feature = "collections")]
    spaces: RwLock<Option<Arc<dyn Introductions>>>,
    /// Joins are to be served and aren't yet
    /// ([`LinkHints::expect_joins`](crate::LinkHints::expect_joins)).
    expects_joins: AtomicBool,
}

impl Served {
    fn now(&self) -> Option<Arc<dyn Introductions>> {
        self.surface.read().clone()
    }

    fn set(&self, surface: Arc<dyn Introductions>) {
        #[cfg(feature = "collections")]
        if !surface.narrows_dialled() {
            *self.spaces.write() = Some(Arc::clone(&surface));
        }
        *self.surface.write() = Some(surface);
    }

    #[cfg(feature = "collections")]
    pub(crate) fn spaces(&self) -> Option<Arc<dyn Introductions>> {
        self.spaces.read().clone()
    }

    /// What answers for the record of a departure: of an old space, the
    /// invitations, also while collections are served.
    fn of_record(&self, record: &Name) -> Option<Arc<dyn Introductions>> {
        #[cfg(feature = "collections")]
        if !crate::grants::is_collection(record) {
            return self.spaces();
        }
        let _ = record;
        self.now()
    }

    #[cfg(feature = "collections")]
    pub(crate) fn expect_joins(&self) {
        self.expects_joins.store(true, Ordering::Relaxed);
    }
}

impl Introductions for Served {
    fn open(&self) -> bool {
        self.now().is_some_and(|s| s.open())
    }

    fn carries(&self, name: &Name) -> bool {
        self.now().is_some_and(|s| s.carries(name))
    }

    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        self.now().is_some_and(|s| s.grant_carries(folder, name))
    }

    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        self.now().is_some_and(|s| s.peer_may_ask(folder, name))
    }

    fn narrows_dialled(&self) -> bool {
        self.expects_joins.load(Ordering::Relaxed)
            || self.now().is_some_and(|s| s.narrows_dialled())
    }

    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        self.now()
            .is_some_and(|s| s.peer_may_answer(folder, person, name))
    }

    fn departure_carries(&self, record: &Name, name: &Name) -> bool {
        self.of_record(record)
            .is_some_and(|s| s.departure_carries(record, name))
    }

    fn writer_namespaces(&self, folder: &Name) -> Vec<Name> {
        self.now()
            .map(|s| s.writer_namespaces(folder))
            .unwrap_or_default()
    }

    fn sync_group(&self, folder: &Name) -> Option<Name> {
        self.now().and_then(|s| s.sync_group(folder))
    }

    fn held_original(&self, name: &Name) -> Option<Name> {
        self.now().and_then(|s| s.held_original(name))
    }

    #[cfg(feature = "collections")]
    fn shared_with(&self, person: &Name) -> Arc<[ndn_surface::Shared]> {
        self.now()
            .map(|s| s.shared_with(person))
            .unwrap_or_default()
    }
}

/// The introduction surface open while an offer is open **or** a code is listed: it carries
/// what the offers carry and the exact record names of the listed codes, nothing more (§8.6).
struct OffersOrCodes {
    offers: Arc<dyn Introductions>,
    codes: Arc<dyn PairingCodes>,
}

impl OffersOrCodes {
    fn code_carries(&self, name: &Name) -> bool {
        self.codes.lists_hint(name)
    }
}

impl Introductions for OffersOrCodes {
    fn open(&self) -> bool {
        self.offers.open() || self.codes.any_listed()
    }

    fn carries(&self, name: &Name) -> bool {
        self.offers.carries(name) || self.code_carries(name)
    }

    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        self.offers.grant_carries(folder, name)
    }

    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        self.offers.peer_may_ask(folder, name)
    }

    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        self.offers.peer_may_answer(folder, person, name)
    }

    fn departure_carries(&self, record: &Name, name: &Name) -> bool {
        self.offers.departure_carries(record, name)
    }

    fn writer_namespaces(&self, folder: &Name) -> Vec<Name> {
        self.offers.writer_namespaces(folder)
    }

    fn sync_group(&self, folder: &Name) -> Option<Name> {
        self.offers.sync_group(folder)
    }

    fn held_original(&self, name: &Name) -> Option<Name> {
        self.offers.held_original(name)
    }

    #[cfg(feature = "collections")]
    fn shared_with(&self, person: &Name) -> Arc<[ndn_surface::Shared]> {
        self.offers.shared_with(person)
    }
}

/// What the introduction links of [`Enrollment::Introduction`] carry.
#[derive(Clone)]
pub(crate) struct Surface(pub(crate) Arc<dyn Introductions>);

impl fmt::Debug for Surface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("introductions")
    }
}

impl PartialEq for Surface {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Surface {}

/// The fact of a failed dial that a device there answered, but takes no links from here for now.
pub(crate) const HELD_OFF: &str = "held-off";

impl Links {
    /// This device takes introduction links from devices it does not know,
    /// while `surface` says an offer is open ([`Introductions::open`]): links
    /// that carry the Interests `surface` carries
    /// ([`Introductions::carries`]) and their answers, nothing else. Once no
    /// offer is open a stranger is refused as any other, with no timer of
    /// this device's; links already up stay until they end. Call it once, on
    /// the device that makes offers.
    pub fn set_introductions(&self, surface: Arc<dyn Introductions>) {
        self.introductions.set(surface);
    }

    /// This device runs its namespace's CA and makes pairing codes: while one is listed
    /// ([`PairingCodes::lists_hint`], open or ended) it takes introduction links from devices
    /// it does not know, as while an offer is open, carrying exactly the listed codes' records
    /// (`<ns>/CA/32=hint/<T>`) besides what open offers carry. Call it once, on the device that
    /// makes codes.
    pub fn set_pairing_codes(&self, codes: Arc<dyn PairingCodes>) {
        *self.pairing_codes.lock() = Some(codes);
    }

    /// What an introduction link a stranger dials in on carries now: the offers' surface, made
    /// the union with the pairing codes' records when the host gives codes; `None` while
    /// neither an offer nor a code is open.
    pub(crate) fn introduction_surface(&self) -> Option<Arc<dyn Introductions>> {
        let offers: Arc<dyn Introductions> = Arc::clone(&self.introductions) as _;
        let surface: Arc<dyn Introductions> = match self.pairing_codes.lock().clone() {
            Some(codes) => Arc::new(OffersOrCodes { offers, codes }),
            None => offers,
        };
        surface.open().then_some(surface)
    }

    /// The fingerprint of the key this device links with now: what a link
    /// hint of this device names.
    pub fn key_fingerprint(&self) -> Option<KeyFingerprint> {
        self.my_fingerprint()
    }

    /// The forwarder's face of the link to the device whose key is `key`, while it is up: to
    /// ask that device alone.
    pub fn face_of(&self, key: &KeyFingerprint) -> Option<FaceId> {
        self.table.face_of(key)
    }

    /// The candidate addresses of this device's listening link socket now,
    /// most promising first, at most [`CANDIDATES_MAX`]: the addresses a
    /// link hint offers. None when this device does not listen.
    pub fn hint_candidates(&self) -> Vec<Candidate> {
        match &self.socket {
            Some(socket) if socket.is_listening() => self.gather(socket),
            _ => Vec::new(),
        }
    }

    /// Where this device takes links, as it knows itself: its listening link socket's host
    /// candidates (a wildcard bind resolved to this host's interface addresses on its port) and
    /// the addresses configured to reach it, best first, at most
    /// [`CANDIDATES_MAX`](crate::policy::CANDIDATES_MAX). Built from this device's own candidate
    /// sources only — never from what a linked device reports seeing it at (which could take an
    /// address's place) nor a port-mapping protocol's answer. None when it does not listen.
    pub fn listen_endpoints(&self) -> Vec<SocketAddr> {
        let Some(socket) = self.socket.as_ref().filter(|s| s.is_listening()) else {
            return Vec::new();
        };
        let Ok(local) = socket.local_addr() else {
            return Vec::new();
        };
        let mut own: Vec<Candidate> = Vec::new();
        for source in &self.candidates {
            for c in source.candidates(local) {
                if matches!(c.kind, CandidateKind::Host | CandidateKind::Advertised)
                    && !own.iter().any(|o| o.addr == c.addr)
                {
                    own.push(c);
                }
            }
        }
        best_first(own, &interfaces())
            .into_iter()
            .map(|c| c.addr)
            .collect()
    }

    /// An introduction link for a device the decision `refusal` turned away,
    /// if this device takes them: only a device that dialled in (no peer
    /// entry expected it) whose key or certificates no namespace held here
    /// vouches for, or whose key one revokes: the link gives it no more than
    /// a stranger with a new key gets, and a person who was removed and is
    /// invited again joins with the key they have. A device a role refused
    /// stays refused.
    pub(crate) fn introduction_link(
        &self,
        refusal: &Refusal,
        fingerprint: KeyFingerprint,
        origin: Origin,
    ) -> Option<Admitted> {
        if !matches!(origin, Origin::Accepted)
            || !matches!(
                refusal.reason,
                CloseReason::Unrecognized | CloseReason::NotServed | CloseReason::Revoked
            )
        {
            return None;
        }
        let surface = self.introduction_surface()?;
        Some(Admitted {
            fingerprint,
            identities: Vec::new(),
            proved: Vec::new(),
            peer: None,
            enrollment: Some(Enrollment::Introduction(Surface(surface))),
            quota: None,
            quotas: Vec::new(),
            grant: None,
            follows: Vec::new(),
            ca: Vec::new(),
            end: Arc::default(),
            reads_only: false,
        })
    }

    /// Where to dial peer `id`: the host's paths, else the addresses it was
    /// dialled at from a link hint.
    pub(crate) fn path_candidates(&self, id: PeerId, peer: &PeerSpec) -> Vec<PathCandidate> {
        if let Some(addrs) = self.introduced.lock().get(&id) {
            return addrs.iter().copied().map(PathCandidate::Address).collect();
        }
        self.paths.candidates(id, peer)
    }

    /// Whether peer `id` has a path to dial.
    pub(crate) fn has_path(&self, id: PeerId, peer: &PeerSpec) -> bool {
        !self.path_candidates(id, peer).is_empty()
    }

    /// Whether the link just admitted frames NDNLPv2 reliability
    /// ([`LinkReliability`](crate::LinkReliability)): when its peer entry
    /// asks for it, or when the option of the kind that made it is on. A
    /// grant link is the grant's kind, an introduction link a stranger
    /// dialled the introduction kind, and a link this device dialled is the
    /// kind of the entry it was dialled as: a first contact, a remembered
    /// peer, or a dial by key.
    pub(crate) fn reliable(&self, admitted: &Admitted, peer: Option<&PeerSpec>) -> bool {
        let kinds = &self.reliability;
        if peer.is_some_and(|p| p.reliability) {
            return true;
        }
        if kinds.granted && admitted.grant.is_some() {
            return true;
        }
        if kinds.introduced
            && matches!(
                admitted.enrollment,
                Some(Enrollment::Introduction(_) | Enrollment::Relay(_, Some(_)))
            )
        {
            return true;
        }
        let Some((id, peer)) = admitted.peer.zip(peer) else {
            return false;
        };
        // A first contact is its own kind until the link is made again (then it is
        // the dial by key it became).
        if self.first_contacts.lock().contains_key(&id) {
            return kinds.first_contact;
        }
        (kinds.remembered && peer.remembered)
            || (kinds.introduced && !peer.remembered && self.introduced.lock().contains_key(&id))
    }

    /// A trust context was adopted: a link to a device dialled by its key
    /// alone, whose namespace this device holds now, is made again so the
    /// device is identified in it (and gets the routes of its identity).
    ///
    /// A first contact ([`dial_first`](Self::dial_first)) is judged first by
    /// the hello its party sent ([`judge_first_contact`](Self::judge_first_contact)),
    /// and only one whose party proved the very device it was dialled for (an
    /// introduction's inviter) is made again, with this device's full hello,
    /// which lets that device identify this one. A relay of the namespace is
    /// widened in place and keeps the first contact's empty hello; a party
    /// that proved no device of it is taken down. A dial by key (whose hello
    /// was full from the start) is made again as before.
    pub(crate) async fn relink_identified(self: &Arc<Self>) {
        let keyring = Arc::clone(self.trust.keyring());
        let ids: Vec<PeerId> = self.first_contacts.lock().keys().copied().collect();
        let mut dialled: HashSet<PeerId> = HashSet::new();
        for id in ids {
            if self.judge_first_contact(id).await {
                dialled.insert(id);
            }
        }
        self.table.relink_identified(
            |peer| {
                if self.first_contacts.lock().contains_key(&peer) && !dialled.contains(&peer) {
                    return false;
                }
                let held = self
                    .peers
                    .get(peer)
                    .and_then(|p| p.device.clone())
                    .is_some_and(|device| keyring.held_for(&device).is_some());
                // Before the link closes, so the dial that follows sends it.
                if held {
                    self.first_contacts.lock().remove(&peer);
                    self.relinked.lock().insert(peer);
                }
                held
            },
            |peer| self.introduced.lock().contains_key(&peer),
        );
    }

    /// This device joined by a code of the device with `key`; `first`: it has no other entry here.
    /// That device took the code's dial for a stranger's, on an introduction link, and what the join
    /// changed there says nothing to a link that is up; this device cannot tell from its side. So
    /// the link is made again, now with the full hello, unless an adoption had it made again
    /// before ([`relink_identified`](Self::relink_identified)). Not to a party that has shown no
    /// certificate of the device dialled: to it this device goes on saying nothing.
    ///
    /// With an entry before this one that device had this one's too, and served it by the hello.
    /// A first contact showed none, so its link is made again then as well.
    pub(crate) fn relink_joined(&self, key: &KeyFingerprint, first: bool) {
        let Some((peer, first_contact)) = self.table.proven_code_dial(key) else {
            return;
        };
        if !first && !first_contact {
            return;
        }
        // Before the link closes, so the dial that follows sends it.
        self.first_contacts.lock().remove(&peer);
        // The link may be the host's entry's, which was never a code's.
        if self.introduced.lock().contains_key(&peer) {
            self.relinked.lock().insert(peer);
        }
        self.table.relink_joined(peer);
    }

    /// Judge the first contact `id` by the hello its party sent, when this
    /// device holds the namespace of the device it was dialled for (else, or
    /// with no hello yet, nothing): on every link made of it and on every
    /// adoption, so neither order of the two decides. `true` when the party is
    /// the very device dialled and its link is not identified yet: it is to be
    /// made again with this device's full hello. A relay of the namespace is
    /// marked one (its link carries the namespace's public key material from
    /// the next packet) and its link routes the namespace, at
    /// [`JOINED_ROUTE_COST`](crate::policy::JOINED_ROUTE_COST), above every
    /// real path's; a party that proves no device of it is taken down, shown
    /// nothing more.
    pub(crate) async fn judge_first_contact(self: &Arc<Self>, id: PeerId) -> bool {
        let Some((device, key, hello, relay_of)) = self.first_contact_party(id) else {
            return false;
        };
        let Some(ns) = self
            .trust
            .keyring()
            .held_for(&device)
            .map(|c| c.namespace().clone())
        else {
            return false;
        };
        let proved = match self
            .judge()
            .identify(&hello.key, &hello.hello, &hello.channel)
            .await
        {
            Ok(p) => {
                let held = || p.identities.iter().filter(|i| i.served.is_none());
                if held().any(|i| i.device == device) {
                    Proved::Dialled
                } else if held().any(|i| i.namespace == ns) {
                    Proved::Relay(ns)
                } else {
                    Proved::Nothing(ns, "it shows no certificate of that namespace".into())
                }
            }
            Err(refusal) => Proved::Nothing(ns, refusal.detail.text),
        };
        match proved {
            Proved::Dialled => !self.table.is_identified(&key),
            Proved::Relay(ns) => {
                // Still a first contact (not taken down while it was judged).
                if !self.first_contacts.lock().contains_key(&id) {
                    return false;
                }
                if relay_of.set(ns.clone()).is_ok() {
                    tracing::info!(
                        target: "face.quic",
                        peer = %device,
                        "the party at this first contact is a relay of {ns}, which this device \
                         follows: the link carries {ns}'s trust context and certificates besides \
                         its routes, and nothing else of {ns}"
                    );
                }
                let route = [crate::host::Route {
                    prefix: ns,
                    cost: crate::policy::JOINED_ROUTE_COST,
                }];
                self.table.add_routes(&key, &route, false, |face, added| {
                    self.faces().add_routes(face, added);
                });
                false
            }
            // Who dialled asked for the trust context there, to see whether the party stands on
            // another line of it: the link says no more of this device than before. A relay's
            // was widened, so one whose certificate ended is taken down.
            Proved::Nothing(ns, why) if relay_of.get().is_none() && self.asks_context(id, &ns) => {
                tracing::info!(
                    target: "face.quic",
                    peer = %device,
                    "the party at this first contact is no device of {ns} as it is held here \
                     ({why}): the link carries what the code needs and its trust context alone"
                );
                false
            }
            Proved::Nothing(ns, why) => {
                let text = format!(
                    "this device holds {ns}, the namespace of {device} it dialled at a first \
                     contact's address, and the party there is no device of it ({why}): the \
                     link is taken down and this device shows it nothing more; check the address \
                     you were given"
                );
                tracing::info!(target: "face.quic", peer = %device, "{text}");
                self.drop_peer(id, &text);
                self.forget_dialled(id);
                false
            }
        }
    }

    /// Whether the dial of `id` asks for the trust context of `ns` over its link.
    fn asks_context(&self, id: PeerId, ns: &Name) -> bool {
        self.peers.get(id).is_some_and(|p| {
            let routes = p.unidentified_routes.as_ref();
            routes.is_some_and(|routes| routes.contains(&ndn_cert::rdr_prefix(ns)))
        })
    }

    /// The first contact `id`'s device, key, party's hello and relay mark,
    /// once its party sent a hello.
    fn first_contact_party(
        &self,
        id: PeerId,
    ) -> Option<(Name, KeyFingerprint, PartyHello, Arc<OnceLock<Name>>)> {
        let peer = self.peers.get(id)?;
        let contacts = self.first_contacts.lock();
        let state = contacts.get(&id)?;
        Some((
            peer.device.clone()?,
            peer.key?,
            state.hello.clone()?,
            Arc::clone(&state.relay_of),
        ))
    }

    /// Dial the device `device` by the key `key` at `addrs` (at most
    /// [`CANDIDATES_MAX`], in order of preference), all at once, within
    /// `within` for the handshakes. `Ok` once a link to the device holding
    /// `key` is up; the link is then kept like a peer's that is not
    /// persistent: made again once when this device comes to hold
    /// `device`'s namespace, and not otherwise. An address whose device
    /// presents another key is no link; the error says which addresses
    /// failed and how.
    ///
    /// `device` is only what a code claimed: the device at that key has
    /// shown no certificate. Until it does (the link made again after this
    /// device holds its namespace) the link routes `routes` — for an
    /// introduction, its introduction prefixes — and not `device`'s names,
    /// so a code naming a device of a namespace this device already
    /// holds does not steer that namespace's Interests to whoever holds the
    /// key. `None`: nothing names the device, only its key (a pairing
    /// record's CA device, dialled holding the namespace already, so it is
    /// identified on this link by the certificates it shows).
    pub async fn dial_by_key(
        self: &Arc<Self>,
        key: KeyFingerprint,
        device: Option<Name>,
        addrs: Vec<SocketAddr>,
        within: Duration,
        routes: Vec<Name>,
    ) -> Result<(), LinkDetail> {
        let label = device
            .as_ref()
            .map_or_else(|| format!("the device of key {key}"), Name::to_string);
        let mut addrs = addrs;
        addrs.truncate(CANDIDATES_MAX);
        if addrs.is_empty() {
            return Err(LinkDetail::new(
                code::DIAL_FAILED,
                format!("no address to dial {label} at: the hint names none this device can use"),
            ));
        }
        if self.my_fingerprint() == Some(key) {
            return Err(LinkDetail::new(
                code::DIAL_FAILED,
                format!("the key of {label} is this device's own: it dials itself by no hint"),
            ));
        }
        // Already linked to that key (an earlier dial, or the device dialled
        // this one): nothing to dial; a join asked again finds its path.
        if self.table.is_up(&key) && !self.table.only_news(&key) {
            return Ok(());
        }
        if let Some(off) = self.turned_off(Some(&key), device.as_ref().as_slice()) {
            return Err(off);
        }
        let entry = PeerSpec {
            label,
            key: Some(key),
            device,
            persistent: false,
            direct: false,
            unidentified_routes: Some(routes),
            ..PeerSpec::default()
        };
        let id = self.add_dialled(entry, addrs.clone());
        match self.dial_or_find(id, key, &addrs, within).await {
            Ok(Some(_handle)) => {
                self.keep_dialled(id);
                Ok(())
            }
            Ok(None) => {
                self.forget_dialled(id);
                Ok(())
            }
            Err(e) => {
                self.watch_failed(id, Some(key), &e, crate::watch::Next::Gone);
                self.forget_dialled(id);
                Err(e)
            }
        }
    }

    /// Dial the device `device` at the one address `addr` with **no key to
    /// expect**, within `within` for the handshake: the key is not in the
    /// code, the hint record fetched over this link names it. `Ok` once a
    /// link to whoever answers is up, with the fingerprint of the key its
    /// handshake proved and the peer the dial added ([`FirstContact`]). The
    /// link is kept as [`dial_by_key`](Self::dial_by_key) keeps its own: not
    /// persistent, judged again once when this device comes to hold
    /// `device`'s namespace (the link is then made again, identified),
    /// and taken down by [`undial_by_key`](Self::undial_by_key) with the key
    /// returned while it is unidentified, or by
    /// [`remove_peer`](Self::remove_peer) with the peer returned whatever it
    /// became.
    ///
    /// `addr` is only where to try, and whoever answers there is a stranger:
    /// the key it proved is no more than a name for its link. Until it
    /// shows a certificate of `device` this device holds the link routes
    /// `routes` — for an introduction, its introduction prefixes — and
    /// nothing else, not the names the code claims for `device`, whatever
    /// key answered, and sends this device's Interests under `routes` only.
    /// A party showing another device of a namespace held here (the
    /// namespace's relay, to a device that holds it already) is admitted
    /// unidentified all the same: never remembered, and taken down by the
    /// join's undial when the record does not hold. **The hello is
    /// empty**: no certificate and no membership is shown to a party nothing
    /// vouches for; the full hello goes only on the link made again to the
    /// very device dialled once this device holds `device`'s namespace. The
    /// dial is judged as
    /// `dial_by_key`'s is once the key is proved: the peer is added with that
    /// key, so the party is admitted as a stranger or refused as it would be
    /// had the code named its key, and a failure leaves no peer, route or
    /// link behind.
    ///
    /// One address only, so no race: [`CANDIDATES_MAX`] bounds a hint's
    /// addresses and a short code's first contact is one. A key this device
    /// already links with is returned with no peer added, no second link
    /// made; this device's own key is refused.
    pub async fn dial_first(
        self: &Arc<Self>,
        device: Name,
        addr: SocketAddr,
        within: Duration,
        routes: Vec<Name>,
    ) -> Result<FirstContact, LinkDetail> {
        let began = Instant::now();
        loop {
            let once = self.dial_first_once(device.clone(), addr, within, routes.clone());
            match once.await {
                // As in `dial_or_find`: the link it gave way to has ended.
                Err(e) if link_exists(&e) && began.elapsed() < within => {}
                done => return done,
            }
        }
    }

    async fn dial_first_once(
        self: &Arc<Self>,
        device: Name,
        addr: SocketAddr,
        within: Duration,
        routes: Vec<Name>,
    ) -> Result<FirstContact, LinkDetail> {
        if !self.is_online() {
            return Err(crate::online::offline_detail());
        }
        if let Some(off) = self.turned_off(None, &[&device]) {
            return Err(off);
        }
        let socket = self.endpoint_for(addr).map_err(|e| {
            LinkDetail::new(
                code::DIAL_FAILED,
                format!("{addr}: no socket to dial the first contact of {device} from ({e})"),
            )
        })?;
        let hs = match tokio::time::timeout(within, socket.connect(addr, None)).await {
            Ok(Ok(hs)) => hs,
            Ok(Err(e)) => {
                return Err(LinkDetail::new(
                    code::DIAL_FAILED,
                    format!("the first contact {addr} of {device} did not link: {e}"),
                ));
            }
            Err(_) => {
                return Err(LinkDetail::new(
                    code::DIAL_FAILED,
                    format!(
                        "the first contact {addr} of {device} did not answer within {} s",
                        within.as_secs_f32()
                    ),
                ));
            }
        };
        let key = hs.peer_key().fingerprint();
        if self.my_fingerprint() == Some(key) {
            let text = format!(
                "the first contact {addr} of {device} answered with this device's own key: \
                 a device dials itself by no code"
            );
            hs.refuse(CloseReason::NotTheExpectedDevice, &text);
            return Err(LinkDetail::new(code::DIAL_FAILED, text));
        }
        // Already linked to that key: this connection is the second of a
        // pair, and the first stays.
        if self.table.is_up(&key) && !self.table.only_news(&key) {
            hs.refuse(
                CloseReason::Replaced,
                "a link between these two devices already exists",
            );
            return Ok(FirstContact { key, added: None });
        }
        let entry = PeerSpec {
            label: device.to_string(),
            key: Some(key),
            device: Some(device),
            persistent: false,
            direct: false,
            unidentified_routes: Some(routes),
            ..PeerSpec::default()
        };
        let id = self.add_dialled(entry, vec![addr]);
        self.first_contacts
            .lock()
            .insert(id, FirstContactState::default());
        match self.establish(hs, Origin::Dialed(id)).await {
            Ok(_handle) => {
                let added = self.keep_dialled(id).then_some(id);
                Ok(FirstContact { key, added })
            }
            // Another dial of this device to the same key came up first (the same as above).
            Err(e) if link_exists(&e.detail) && self.table.is_up(&key) => {
                self.forget_dialled(id);
                Ok(FirstContact { key, added: None })
            }
            Err(e) => {
                self.watch_failed(id, Some(key), &e.detail, crate::watch::Next::Gone);
                self.forget_dialled(id);
                Err(e.detail)
            }
        }
    }

    /// Add the entry of a code's dial to `addrs`. Whoever finds it among the peers finds it among
    /// the dialled ones too: a link that comes in meanwhile must not take it for the host's.
    pub(crate) fn add_dialled(&self, entry: PeerSpec, addrs: Vec<SocketAddr>) -> PeerId {
        let mut introduced = self.introduced.lock();
        let id = self.peers.add(entry);
        introduced.insert(id, addrs);
        id
    }

    /// Peer `id`, added by a dial by key, has its link: keep it as a peer
    /// that is not persistent, dialled again by its key at the address it
    /// was dialled at while the link drops, until that ends. `false` when the
    /// link is not its own: the host has an entry for the device, whose link it
    /// is, and the peer is forgotten.
    fn keep_dialled(self: &Arc<Self>, id: PeerId) -> bool {
        let key = self.peers.get(id).and_then(|p| p.key);
        let linked = key.is_some_and(|key| self.table.is_up(&key));
        if linked && self.table.link_to(id).is_none() {
            self.forget_dialled(id);
            return false;
        }
        let ctl = self.ctl(id);
        let weak = Arc::downgrade(self);
        self.spawn(async move {
            dial_loop(weak.clone(), id, ctl).await;
            if let Some(links) = weak.upgrade() {
                links.forget_dialled(id);
            }
        });
        true
    }

    /// Peer `id`, added by [`dial_by_key`](Self::dial_by_key), is over.
    pub(crate) fn forget_dialled(&self, id: PeerId) {
        // First: an entry not in `introduced` is taken for the host's.
        self.peers.remove(id);
        self.introduced.lock().remove(&id);
        self.first_contacts.lock().remove(&id);
        self.relinked.lock().remove(&id);
        self.hinted.lock().remove(&id);
        self.ctls.lock().remove(&id);
        self.watch_forget(id);
    }

    /// Take down the link [`dial_by_key`](Self::dial_by_key) made to the
    /// device with key `key`, for `why`, if it is still what that dial made:
    /// a peer the dial added whose link has shown no certificate this device
    /// holds (whatever enrollment the party told this device it is on: that
    /// is the party's word). A link that was up before the dial, or that has
    /// been identified since (the join went on and this device holds the
    /// device's namespace), is kept. The join that dialled it failed, or its
    /// record named another key, so what answered at that key proved nothing
    /// and keeps no route.
    pub fn undial_by_key(&self, key: KeyFingerprint, why: &str) {
        let ids: Vec<PeerId> = self.introduced.lock().keys().copied().collect();
        let mut undone = false;
        for id in ids {
            if self.peers.get(id).and_then(|p| p.key) != Some(key) {
                continue;
            }
            if self.table.is_identified(&key) && !self.serves_nothing(&key, id) {
                // To the device there it is a stranger's still, when it is a first contact.
                self.relink_joined(&key, false);
                continue;
            }
            self.drop_peer(id, why);
            self.forget_dialled(id);
            undone = true;
        }
        // Last: it takes away the memory's entry, whose link is to be closed above.
        if undone {
            self.forget_soon(key);
        }
    }

    /// Whether the peer `id` of key `key`, which this device dialled, has no
    /// part in anything here: no entry for its key, not of this person, not
    /// listed by the host, and links narrowed to what entries give.
    pub(crate) fn serves_nothing(&self, key: &KeyFingerprint, id: PeerId) -> bool {
        let device = self.peers.get(id).and_then(|p| p.device.clone());
        device.is_some_and(|d| self.no_entry(key, &d).is_some() && !self.hosts_list(key, &d))
    }

    /// Forget the peer of `key` in the link memory, without waiting for the
    /// store.
    pub(crate) fn forget_soon(&self, key: KeyFingerprint) {
        if let Some(memory) = self.memory.get().cloned() {
            memory.drop_record(&key);
            self.spawn(async move { memory.unstore(&key).await });
        }
    }

    /// [`dial_race`](Self::dial_race), or `None` when another dial of this
    /// device to `key` came up first ([`DialTurns`](crate::table::DialTurns)):
    /// its link is the one asked for. If that has ended by now, this dial gave
    /// way for nothing and is made again, for a link or for what refuses one.
    pub(crate) async fn dial_or_find(
        self: &Arc<Self>,
        id: PeerId,
        key: KeyFingerprint,
        addrs: &[SocketAddr],
        within: Duration,
    ) -> Result<Option<LinkHandle>, LinkDetail> {
        let began = Instant::now();
        loop {
            match self.dial_race(id, key, addrs, within).await {
                Ok(handle) => return Ok(Some(handle)),
                Err(e) if link_exists(&e) => {
                    if self.table.is_up(&key) {
                        return Ok(None);
                    }
                    if began.elapsed() >= within {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The handshakes to every address at once, the first to succeed
    /// established as peer `id`'s link; the others dropped.
    pub(crate) async fn dial_race(
        self: &Arc<Self>,
        id: PeerId,
        key: KeyFingerprint,
        addrs: &[SocketAddr],
        within: Duration,
    ) -> Result<LinkHandle, LinkDetail> {
        let mut others = Vec::new();
        self.dial_race_past(id, key, addrs, within, &mut others)
            .await
    }

    /// [`Self::dial_race`], and into `others` who answered with another key, and where.
    pub(crate) async fn dial_race_past(
        self: &Arc<Self>,
        id: PeerId,
        key: KeyFingerprint,
        addrs: &[SocketAddr],
        within: Duration,
        others: &mut Vec<(KeyFingerprint, SocketAddr)>,
    ) -> Result<LinkHandle, LinkDetail> {
        if !self.is_online() {
            return Err(crate::online::offline_detail());
        }
        let mut failed: Vec<String> = Vec::new();
        let mut held_off = false;
        let mut attempts = JoinSet::new();
        for &addr in addrs {
            match self.endpoint_for(addr) {
                Ok(socket) => {
                    attempts.spawn(
                        self.tasks
                            .track(async move { (addr, socket.connect(addr, Some(key)).await) }),
                    );
                }
                Err(e) => failed.push(format!("{addr}: no socket to dial from ({e})")),
            }
        }
        let handshake = async {
            while let Some(done) = attempts.join_next().await {
                match done {
                    Ok(Some((_, Ok(hs)))) => return Some(hs),
                    Ok(Some((addr, Err(e)))) => {
                        if let LinkError::UnexpectedKey { presented, .. } = &e {
                            others.push((*presented, addr));
                        }
                        held_off |= matches!(
                            &e,
                            LinkError::Refused {
                                reason: Some(CloseReason::Busy),
                                ..
                            }
                        );
                        failed.push(format!("{addr}: {e}"));
                    }
                    Ok(None) => failed.push(
                        "a dial stopped: the links are shutting down; dial again once they run"
                            .into(),
                    ),
                    Err(e) => failed.push(format!("a dial ended abnormally: {e}")),
                }
            }
            None
        };
        let outcome = tokio::time::timeout(within, handshake).await;
        attempts.abort_all();
        // What a device there says before a handshake is a fact of its own: it is up.
        let failure = |text: String| {
            let detail = LinkDetail::new(code::DIAL_FAILED, text);
            match held_off {
                true => detail.with(HELD_OFF, "true"),
                false => detail,
            }
        };
        let hs = match outcome {
            Ok(Some(hs)) => hs,
            Ok(None) => {
                return Err(failure(format!(
                    "no address linked to the device with key {key}: {}",
                    failed.join("; ")
                )));
            }
            Err(_) => {
                let answered = if failed.is_empty() {
                    String::new()
                } else {
                    format!(": {}; the others did not answer", failed.join("; "))
                };
                return Err(failure(format!(
                    "no address linked to the device with key {key} within {} s ({} tried){answered}",
                    within.as_secs_f32(),
                    addrs.len()
                )));
            }
        };
        self.establish(hs, Origin::Dialed(id))
            .await
            .map_err(|e| e.detail)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! [`Links::dial_first`] on real QUIC between two [`Links`] over loopback:
    //! the party at an address is linked by whatever key its handshake
    //! proves, and the link routes only what it was dialled for.

    use std::sync::atomic::{AtomicU64, Ordering};

    use bytes::Bytes;
    use ndn_face_quic::{KeyError, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
    use ndn_security::{Certificate, Ed25519Signer, Keyring};
    use ndn_transport::{Face, FaceId, FaceKind};
    use parking_lot::Mutex;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::{ConfiguredEndpoints, FaceSink, LinkSetup, LinkTrust, RelayService, Route};

    pub(crate) fn key(seed: u8) -> LinkKey {
        LinkKey::from_signer(Arc::new(Ed25519Signer::from_seed(
            &[seed; 32],
            format!("/ns/member/d{seed}/KEY/k").parse().unwrap(),
        )))
        .unwrap()
    }

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// No namespace held, and the certificates it shows: the devices are strangers.
    struct NoTrust(Arc<Keyring>, Vec<Bytes>);

    impl LinkTrust for NoTrust {
        fn keyring(&self) -> &Arc<Keyring> {
            &self.0
        }
        fn own_chain(&self) -> Vec<Bytes> {
            self.1.clone()
        }
        fn known_certificate(&self, _: &Name) -> Option<Certificate> {
            None
        }
        fn known_certificate_of_key(&self, _: &KeyFingerprint) -> Option<Certificate> {
            None
        }
    }

    /// A listener's introductions: an offer open or not, and no name carried
    /// (these cases look at the dialler's side).
    struct Offers(bool);

    impl Introductions for Offers {
        fn open(&self) -> bool {
            self.0
        }
        fn carries(&self, _: &Name) -> bool {
            false
        }
        fn grant_carries(&self, _: &Name, _: &Name) -> bool {
            false
        }
        fn departure_carries(&self, _: &Name, _: &Name) -> bool {
            false
        }
    }

    /// The forwarder's side, remembering the link faces and the routes the
    /// links gave them.
    #[derive(Default)]
    pub(crate) struct Faces {
        next: AtomicU64,
        live: Mutex<Vec<FaceId>>,
        routes: Mutex<Vec<(FaceId, Route)>>,
    }

    impl Faces {
        /// The prefixes routed over link faces now, sorted.
        pub(crate) fn prefixes(&self) -> Vec<Name> {
            let mut out: Vec<Name> = self
                .routes
                .lock()
                .iter()
                .map(|(_, r)| r.prefix.clone())
                .collect();
            out.sort();
            out
        }
    }

    impl FaceSink for Faces {
        fn alloc_face_id(&self) -> FaceId {
            FaceId(self.next.fetch_add(1, Ordering::SeqCst) + 1)
        }
        fn add_face(&self, face: Face, _: CancellationToken) {
            if face.kind() == FaceKind::Quic {
                self.live.lock().push(face.id());
            }
        }
        fn remove_face(&self, face: FaceId) {
            self.live.lock().retain(|f| *f != face);
            self.routes.lock().retain(|(f, _)| *f != face);
        }
        fn add_routes(&self, face: FaceId, routes: &[Route]) {
            if self.live.lock().contains(&face) {
                self.routes
                    .lock()
                    .extend(routes.iter().map(|r| (face, r.clone())));
            }
        }
        fn remove_routes(&self, face: FaceId, prefixes: &[Name]) {
            self.routes
                .lock()
                .retain(|(f, r)| *f != face || !prefixes.contains(&r.prefix));
        }
        fn routes_to(&self, face: FaceId) -> bool {
            self.routes.lock().iter().any(|(f, _)| *f == face)
        }
        fn transit(&self, _: &Name, _: bool) {}
    }

    /// One device: its links, what its forwarder was given, the address it
    /// listens at (when it does) and its key; and whether it is slow.
    pub(crate) struct Party {
        pub(crate) links: Arc<Links>,
        pub(crate) faces: Arc<Faces>,
        pub(crate) addr: Option<SocketAddr>,
        pub(crate) key: KeyFingerprint,
        slow: Arc<AtomicBool>,
    }

    /// A key that takes its time while the device is slow. It is asked for last before a link is
    /// recorded, so the other end records it first.
    struct SlowKey(LinkKey, Arc<AtomicBool>);

    impl LinkKeySource for SlowKey {
        fn current(&self) -> Result<LinkKey, KeyError> {
            if self.1.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
            }
            self.0.current()
        }
    }

    /// A device with key seed `seed`. `listen`: a loopback socket, taking an
    /// introduction link from a stranger while `offer_open`.
    pub(crate) fn party(
        seed: u8,
        listen: bool,
        offer_open: bool,
        cancel: &CancellationToken,
    ) -> Party {
        party_showing(Vec::new(), seed, listen, offer_open, cancel)
    }

    /// [`party`], showing `chain` in its hellos.
    fn party_showing(
        chain: Vec<Bytes>,
        seed: u8,
        listen: bool,
        offer_open: bool,
        cancel: &CancellationToken,
    ) -> Party {
        let key = key(seed);
        let fingerprint = key.fingerprint();
        let slow = Arc::new(AtomicBool::new(false));
        let key: Arc<dyn LinkKeySource> = Arc::new(SlowKey(key, Arc::clone(&slow)));
        let transport = LinkTransportConfig::default();
        let socket = listen.then(|| {
            Arc::new(
                LinkEndpoint::bind(
                    "127.0.0.1:0".parse().unwrap(),
                    Arc::clone(&key),
                    &transport,
                    true,
                )
                .unwrap(),
            )
        });
        let addr = socket.as_ref().map(|s| s.local_addr().unwrap());
        let faces = Arc::new(Faces::default());
        let links = Links::start(
            LinkSetup {
                peers: Vec::new(),
                key,
                trust: Arc::new(NoTrust(Arc::new(Keyring::new()), chain)),
                faces: Arc::clone(&faces) as Arc<dyn FaceSink>,
                paths: Arc::new(ConfiguredEndpoints),
                candidates: Vec::new(),
                socket,
                transport,
                relays: Default::default(),
                service: RelayService::default(),
                direct: Default::default(),
                reliability: Default::default(),
            },
            cancel.child_token(),
            &tokio_util::task::TaskTracker::new(),
        );
        if listen {
            links.set_introductions(Arc::new(Offers(offer_open)));
        }
        Party {
            links,
            faces,
            addr,
            key: fingerprint,
            slow,
        }
    }

    /// The routes a first contact is dialled for.
    fn routes() -> Vec<Name> {
        vec![
            n("/alice/member/laptop/32=held"),
            n("/alice/member/laptop/32=intro"),
        ]
    }

    fn sorted(mut names: Vec<Name>) -> Vec<Name> {
        names.sort();
        names
    }

    pub(crate) async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "not within 10 s: {what}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_party_at_the_address_is_linked_by_the_key_it_proves_and_only_the_routes_are_made()
    {
        let cancel = CancellationToken::new();
        let listener = party(1, true, true, &cancel);
        let joiner = party(2, false, false, &cancel);
        let device = n("/alice/member/laptop");

        let proved = joiner
            .links
            .dial_first(
                device.clone(),
                listener.addr.unwrap(),
                Duration::from_secs(10),
                routes(),
            )
            .await
            .unwrap_or_else(|e| panic!("{e:?}"))
            .key;
        assert_eq!(proved, listener.key, "the key the handshake proved");
        assert_eq!(
            joiner.faces.prefixes(),
            sorted(routes()),
            "the link routes what it was dialled for and no name of the claimed device"
        );
        // The link is the key's, a peer the dial added: not persistent, no
        // certificate shown.
        let report = joiner.links.report();
        let link = report
            .links
            .iter()
            .find(|l| l.key == Some(listener.key))
            .unwrap_or_else(|| panic!("{report:#?}"));
        assert!(!link.paths.is_empty(), "{link:#?}");

        // The dial that made it takes it down again.
        joiner
            .links
            .undial_by_key(proved, "the join that dialled it failed");
        until("the link and its routes are gone", || {
            joiner.links.report().links.is_empty() && joiner.faces.prefixes().is_empty()
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_already_linked_is_returned_and_no_second_link_is_made() {
        let cancel = CancellationToken::new();
        let listener = party(3, true, true, &cancel);
        let joiner = party(4, false, false, &cancel);
        let dial = || {
            joiner.links.dial_first(
                n("/alice/member/laptop"),
                listener.addr.unwrap(),
                Duration::from_secs(10),
                routes(),
            )
        };
        let first = dial().await.unwrap_or_else(|e| panic!("{e:?}"));
        let second = dial().await.unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(first.key, second.key);
        assert_eq!(first.key, listener.key);
        assert!(first.added.is_some(), "the first dial adds its peer");
        assert_eq!(second.added, None, "the second dial adds no peer");
        assert_eq!(joiner.links.report().links.len(), 1);
        assert_eq!(joiner.faces.live.lock().len(), 1);
    }

    /// The inviter dials a joiner, as its memory does with one it knows, while the joiner's first
    /// contact is up: that link stays at both ends, whoever has the smaller key, and the dial is
    /// told that there is one, whichever end closes it first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_inviters_dial_takes_no_first_contact_away() {
        let cancel = CancellationToken::new();
        let keys = [(21, 22), (22, 21)];
        for ((inviter, joiner), joiner_first) in
            keys.into_iter().flat_map(|k| [(k, true), (k, false)])
        {
            let name = n(&format!("/ns/member/d{inviter}/KEY/k"));
            let signer = Ed25519Signer::from_seed(&[inviter; 32], name.clone());
            let own = ndn_security::cert_name::new_cert_name(&name, "self");
            let public = signer.public_key_bytes();
            let certificate =
                ndn_security::encode_cert_data(&own, &public, &signer, 0, u64::MAX / 2);
            let chain = vec![certificate.await.unwrap()];
            let inviter = party_showing(chain, inviter, true, true, &cancel);
            let joiner = party(joiner, true, true, &cancel);
            let (device, at) = (n("/alice/member/laptop"), inviter.addr.unwrap());
            let within = Duration::from_secs(5);
            let contact = joiner.links.dial_first(device, at, within, routes());
            contact.await.unwrap();
            until("up at both", || inviter.links.table.is_up(&joiner.key)).await;
            let faces = || {
                let of = |p: &Party| p.faces.live.lock().clone();
                (of(&inviter), of(&joiner))
            };
            let up = faces();
            let slow = if joiner_first { &inviter } else { &joiner };
            slow.slow.store(true, Ordering::SeqCst);

            let at = vec![joiner.addr.unwrap()];
            let entry = PeerSpec {
                key: Some(joiner.key),
                ..PeerSpec::default()
            };
            let id = inviter.links.add_dialled(entry, at.clone());
            let dial = inviter.links.dial_race(id, joiner.key, &at, within);
            let why = dial.await.map(|_| "a second link").unwrap_err();
            assert!(link_exists(&why), "{why:?}");
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(faces(), up);
            assert!(joiner.links.table.is_up(&inviter.key));
        }
    }

    /// Two dials at once, and the link of the one that comes first ends at some moment: the other
    /// gives way to it only if it is there to be used, and is linked in any case.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dial_that_gave_way_to_a_link_that_ended_is_made_again() {
        let cancel = CancellationToken::new();
        let within = Duration::from_secs(5);
        let device = n("/alice/member/laptop");
        let two = || {
            let listener = party(7, true, true, &cancel);
            let at = listener.addr.unwrap();
            (listener, party(8, false, false, &cancel), at)
        };
        let (mut listener, mut joiner, mut at) = two();
        for round in 0..60u64 {
            // A listener refuses an address that dials so often.
            if round > 0 && round % 6 == 0 {
                (listener, joiner, at) = two();
            }
            let by_key = joiner.links.dial_by_key(
                listener.key,
                Some(device.clone()),
                vec![at],
                within,
                routes(),
            );
            let first = joiner
                .links
                .dial_first(device.clone(), at, within, routes());
            let ends = {
                let links = Arc::clone(&joiner.links);
                let key = listener.key;
                std::thread::spawn(move || {
                    while !links.table.is_up(&key) {
                        std::thread::yield_now();
                    }
                    std::thread::sleep(Duration::from_micros(round * 37 % 3000));
                    links.table.close_all(CloseReason::Released, "it ends");
                })
            };
            let (by_key, first) = tokio::join!(by_key, first);
            assert!(by_key.is_ok(), "round {round}: {by_key:?}");
            assert!(first.is_ok(), "round {round}: {first:?}");
            ends.join().unwrap();
            until("nothing is left", || {
                joiner.links.undial_by_key(listener.key, "next round");
                joiner.links.report().links.is_empty()
            })
            .await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_device_does_not_dial_itself_by_a_first_contact() {
        let cancel = CancellationToken::new();
        let myself = party(5, true, true, &cancel);
        let refused = myself
            .links
            .dial_first(
                n("/alice/member/laptop"),
                myself.addr.unwrap(),
                Duration::from_secs(10),
                routes(),
            )
            .await
            .expect_err("a device is not its own first contact");
        assert_eq!(refused.code, code::DIAL_FAILED);
        assert!(refused.text.contains("own"), "{}", refused.text);
        assert!(myself.faces.prefixes().is_empty());
        assert!(
            !myself
                .links
                .report()
                .links
                .iter()
                .any(|l| l.key == Some(myself.key)),
            "{:#?}",
            myself.links.report()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_address_nothing_answers_at_fails_within_the_time_given_and_leaves_nothing() {
        let cancel = CancellationToken::new();
        let joiner = party(6, false, false, &cancel);
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = dead.local_addr().unwrap();

        let started = Instant::now();
        let failed = joiner
            .links
            .dial_first(
                n("/alice/member/laptop"),
                at,
                Duration::from_secs(2),
                routes(),
            )
            .await
            .expect_err("nothing answers");
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "the dial is bounded"
        );
        assert_eq!(failed.code, code::DIAL_FAILED);
        assert!(failed.text.contains(&at.to_string()), "{}", failed.text);
        assert!(joiner.links.report().links.is_empty());
        assert!(joiner.faces.prefixes().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_party_that_takes_no_introduction_link_leaves_no_peer_and_no_route() {
        let cancel = CancellationToken::new();
        // No offer is open: the party refuses a stranger as any other.
        let listener = party(7, true, false, &cancel);
        let joiner = party(8, false, false, &cancel);
        let failed = joiner
            .links
            .dial_first(
                n("/alice/member/laptop"),
                listener.addr.unwrap(),
                Duration::from_secs(10),
                routes(),
            )
            .await
            .expect_err("a stranger is refused while no offer is open");
        assert!(!failed.text.is_empty(), "{failed:?}");
        assert!(joiner.links.report().links.is_empty());
        assert!(joiner.faces.prefixes().is_empty());
    }

    /// Devices at one address were refused until it cooled down. Once an offer is open, the
    /// joiner behind the same address is linked at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_open_offer_is_reached_from_an_address_refused_too_often() {
        let cancel = CancellationToken::new();
        let listener = party(11, true, false, &cancel);
        let dial = |joiner: Arc<Links>| {
            let at = listener.addr.unwrap();
            async move {
                let device = n("/alice/member/laptop");
                let within = Duration::from_secs(10);
                joiner.dial_first(device, at, within, routes()).await
            }
        };
        let stranger = party(12, false, false, &cancel);
        let mut last = String::new();
        for _ in 0..9 {
            let refused = dial(Arc::clone(&stranger.links)).await;
            last = refused.expect_err("no offer is open").text;
        }
        assert!(last.contains("from this address"), "{last}");
        listener.links.set_introductions(Arc::new(Offers(true)));
        let joiner = party(13, false, false, &cancel);
        let linked = dial(Arc::clone(&joiner.links)).await;
        assert_eq!(linked.expect("linked").key, listener.key);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_offline_device_dials_nobody() {
        let cancel = CancellationToken::new();
        let listener = party(9, true, true, &cancel);
        let joiner = party(10, false, false, &cancel);
        joiner.links.set_online(false);
        let failed = joiner
            .links
            .dial_first(
                n("/alice/member/laptop"),
                listener.addr.unwrap(),
                Duration::from_secs(5),
                routes(),
            )
            .await
            .expect_err("offline");
        assert_eq!(failed.code, code::OFFLINE, "{failed:?}");
        assert!(joiner.links.report().links.is_empty());
    }

    /// A CA device's pairing codes: the namespaces with one open, the record names of the
    /// listed ones (open or ended).
    struct Codes {
        open: Mutex<Vec<Name>>,
        listed: Mutex<Vec<Name>>,
    }

    impl PairingCodes for Codes {
        fn code_open_for(&self, ns: &Name) -> bool {
            self.open.lock().contains(ns)
        }
        fn asks_again_for(&self, _: &Name) -> bool {
            false
        }
        fn lists_hint(&self, name: &Name) -> bool {
            self.listed.lock().contains(name)
        }
        fn any_listed(&self) -> bool {
            !self.listed.lock().is_empty()
        }
        fn code_requests_for(&self, _: &Name, _: &KeyFingerprint) -> Vec<CodeRequest> {
            Vec::new()
        }
    }

    /// A code made on one network (pairing.md §5): with no offer open but a pairing code open,
    /// the CA device takes a stranger's first contact on an introduction link that carries the
    /// code's record under `<ns>/CA/32=hint` and no NDNCERT name; once no code is open a
    /// stranger is refused as any other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_lan_code_via_intro_surface_union() {
        let cancel = CancellationToken::new();
        let laptop = party(11, true, false, &cancel);
        let codes = Arc::new(Codes {
            open: Mutex::new(vec![n("/home")]),
            listed: Mutex::new(vec![n("/home/CA/32=hint/t")]),
        });
        laptop
            .links
            .set_pairing_codes(Arc::clone(&codes) as Arc<dyn PairingCodes>);
        let surface = laptop
            .links
            .introduction_surface()
            .expect("a code is open: the surface is open");
        assert!(
            surface.carries(&n("/home/CA/32=hint/t")),
            "the code's record"
        );
        for refused in [
            "/home/CA/NEW",
            "/home/CA/INFO",
            "/home/CA/32=intro/x",
            "/intro/offer",
            "/home/CA/32=hint/other",
            "/home/CA/32=hint/t/more",
            "/home/CA/32=hint",
        ] {
            assert!(!surface.carries(&n(refused)), "{refused} is not carried");
        }

        let phone = party(12, false, false, &cancel);
        let ca = n("/home/CA");
        let routes: Vec<Name> = vec![n("/home/CA/32=intro"), n("/home/CA/32=hint")];
        let proved = phone
            .links
            .dial_first(
                ca.clone(),
                laptop.addr.unwrap(),
                Duration::from_secs(10),
                routes.clone(),
            )
            .await
            .unwrap_or_else(|e| panic!("the CA device takes the first contact: {e:?}"))
            .key;
        assert_eq!(proved, laptop.key);
        phone.links.undial_by_key(proved, "done");
        until("the first contact is gone", || {
            phone.links.report().links.is_empty()
        })
        .await;

        // The code ended and the CA no longer lists it: no offer and no code, a stranger is
        // refused.
        codes.open.lock().clear();
        codes.listed.lock().clear();
        assert!(laptop.links.introduction_surface().is_none());
        let other = party(13, false, false, &cancel);
        other
            .links
            .dial_first(ca, laptop.addr.unwrap(), Duration::from_secs(10), routes)
            .await
            .expect_err("no code is open: a stranger is refused");
        assert!(other.links.report().links.is_empty());
    }

    /// R25: a code that ended (used, expired, withdrawn) but that the CA still lists keeps the
    /// first contact for exactly its record name, so the signed record saying why it ended
    /// reaches the joiner; no other name of the CA is carried.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ended_listed_code_admits_a_first_contact_for_its_record_alone() {
        let cancel = CancellationToken::new();
        let laptop = party(14, true, false, &cancel);
        let codes = Arc::new(Codes {
            open: Mutex::new(Vec::new()),
            listed: Mutex::new(vec![n("/home/CA/32=hint/ended")]),
        });
        laptop
            .links
            .set_pairing_codes(Arc::clone(&codes) as Arc<dyn PairingCodes>);
        let surface = laptop
            .links
            .introduction_surface()
            .expect("an ended code is still listed: the surface is open for its record");
        assert!(surface.carries(&n("/home/CA/32=hint/ended")));
        for refused in [
            "/home/CA/32=hint/other",
            "/home/CA/32=hint/ended/more",
            "/home/CA/NEW",
            "/home/KEY/k",
        ] {
            assert!(!surface.carries(&n(refused)), "{refused} is not carried");
        }
        let phone = party(15, false, false, &cancel);
        let proved = phone
            .links
            .dial_first(
                n("/home/CA"),
                laptop.addr.unwrap(),
                Duration::from_secs(10),
                vec![n("/home/CA/32=hint")],
            )
            .await
            .unwrap_or_else(|e| panic!("the ended code's record is reachable: {e:?}"))
            .key;
        assert_eq!(proved, laptop.key);
    }
}
