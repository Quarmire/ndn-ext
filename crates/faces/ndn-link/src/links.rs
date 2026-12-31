//! Running the links: accepting, dialling, establishing, and keeping them,
//! and their direct paths.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;

use ndn_face_quic::{
    CloseReason, Handshaken, Incoming, KeyFingerprint, LinkEndpoint, LinkError, LinkHandle,
    LinkHello, LinkKeySource, LinkTransportConfig, PathSession, ScopeCounts, SideStats,
};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
use ndn_transport::reliability::ReliabilityConfig;
use ndn_transport::{Face, FaceId, LpLinkService};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::admission::{
    Admitted, Enrollment, Identity, Judge, decode_certificate, device_of, hello_chain, list,
    own_memberships,
};
use crate::asleep::{RelayService, Sleepers};
use crate::candidates::CandidateSource;
use crate::control::{PeerCtl, REMOVED, TURNED_OFF, activity, idle_check, release};
use crate::departures::Departures;
use crate::direct::{Direct, Whom, direct_up};
use crate::grants::Grants;
use crate::host::{FaceSink, LinkTrust, PathCandidate, PathSource};
use crate::introduce::Introductions;
use crate::joined::{CollectionPaths, JoinedRoutes, JoinedSet};
use crate::line_proof::Side;
use crate::peer::{LinkMode, LinkReliability, PeerId, PeerSpec, Peers};
use crate::policy::{Backoff, ENROLLMENT_IDLE, MESSAGE_DEADLINE, NEWS_LIFE};
use crate::presence::{DirectOptions, MemberEntry, Present};
use crate::relays::RelayOptions;
use crate::rights::Who;
use crate::routes::{RelayRoutes, collection_grant_routes, grant_group_routes, routes_for};
use crate::serving::QuotaState;
use crate::signal::Signal;
use crate::slots::EnrollmentSlots;
use crate::status::{DirectState, DirectStatus, LinkReport, LinkStatus, PathKind, PathStatus};
use crate::table::{
    ALREADY_LINKED, DialTurns, LinkPath, LinkTable, NotRegistered, Registration, closed_text,
};
use crate::waiting::{WaitFor, Waiting};
use crate::watch::{LinkStates, Next};

/// What a host gives [`Links::start`].
pub struct LinkSetup {
    /// The devices this one links with; a peer's [`PeerId`] is its index
    /// here.
    pub peers: Vec<PeerSpec>,
    /// The key this device links with now.
    pub key: Arc<dyn LinkKeySource>,
    pub trust: Arc<dyn LinkTrust>,
    pub faces: Arc<dyn FaceSink>,
    pub paths: Arc<dyn PathSource>,
    /// Where this device's own direct-path candidates come from, besides
    /// the reflexive addresses its links report: its interfaces
    /// ([`HostCandidates`](crate::HostCandidates)), configured addresses
    /// ([`AdvertisedCandidates`](crate::AdvertisedCandidates)), a port
    /// mapping.
    pub candidates: Vec<Arc<dyn CandidateSource>>,
    /// The host's link socket, bound with the same `key` and `transport`:
    /// links are accepted on it when it listens, and dialled from it for
    /// its address family (so other devices see one address for this one).
    /// Dials of the other family, or all dials without it, use a dial-only
    /// socket on an address the system picks.
    pub socket: Option<Arc<LinkEndpoint>>,
    pub transport: LinkTransportConfig,
    /// Which relays this device uses.
    pub relays: RelayOptions,
    /// What this device offers as a relay: whom it serves, and whether it
    /// holds Interests for and wakes devices asleep here.
    pub service: RelayService,
    /// Direct paths by membership.
    pub direct: DirectOptions,
    /// Which of the links this device makes frame NDNLPv2 reliability, by
    /// how they came to be; a configured peer's own entry asks for it.
    pub reliability: LinkReliability,
}

/// How a connection came to be, for [`Links::establish`].
#[derive(Clone, Copy, Debug)]
pub(crate) enum Origin {
    /// This device dialled the peer.
    Dialed(PeerId),
    /// Another device dialled this one.
    Accepted,
    /// This device dialled the direct path of a punch.
    Direct(PathSession),
}

/// This device's links.
pub struct Links {
    pub(crate) key: Arc<dyn LinkKeySource>,
    pub(crate) trust: Arc<dyn LinkTrust>,
    faces: Arc<dyn FaceSink>,
    pub(crate) paths: Arc<dyn PathSource>,
    pub(crate) candidates: Vec<Arc<dyn CandidateSource>>,
    pub(crate) peers: Peers,
    transport: LinkTransportConfig,
    pub(crate) socket: Option<Arc<LinkEndpoint>>,
    /// Dial-only sockets, by address family (`true`: IPv4).
    pub(crate) dialers: Mutex<HashMap<bool, Arc<LinkEndpoint>>>,
    /// [`Links::shutdown`] began: nothing is dialled any more. Set and read
    /// under the lock of `dialers`, so that the shutdown tells and closes
    /// every socket ever dialled from.
    stopping: AtomicBool,
    pub(crate) table: LinkTable,
    /// One dialled connection at a time through the registration of its link, per device
    /// dialled ([`DialTurns`]).
    dial_turns: DialTurns,
    enrollment_slots: EnrollmentSlots,
    /// Of the links for a namespace's news that others dialled.
    news_slots: EnrollmentSlots,
    /// Of the links that only a recovery made here admits, for devices that ask again.
    again_slots: EnrollmentSlots,
    pub(crate) direct: Direct,
    signal: OnceLock<Arc<Signal>>,
    pub(crate) waiting: OnceLock<Arc<Waiting>>,
    pub(crate) relay_options: RelayOptions,
    /// Which kinds of link frame NDNLPv2 reliability.
    pub(crate) reliability: LinkReliability,
    pub(crate) service: RelayService,
    pub(crate) quotas: QuotaState,
    /// What the scopes of this device's links dropped for rate and Nacked, in
    /// total ([`LinkReport::frames_over_rate`]).
    pub(crate) scope_counts: Arc<ScopeCounts>,
    /// The grants of links to the people this device introduced.
    pub(crate) grants: Grants,
    /// The departure marks, and what a person let go is told
    /// ([`Links::depart`]).
    pub(crate) departures: Departures,
    pub(crate) direct_options: DirectOptions,
    pub(crate) ctls: Mutex<HashMap<PeerId, Arc<PeerCtl>>>,
    pub(crate) active: AtomicBool,
    /// Namespace relays the host removed: not added again.
    pub(crate) dismissed: Mutex<HashSet<String>>,
    pub(crate) sleepers: Sleepers,
    /// Members this device punches by presence, by key.
    pub(crate) members: Mutex<HashMap<KeyFingerprint, MemberEntry>>,
    /// The devices each relay this device is linked to lists as linked to it
    /// too (its presence): what says a relay both devices use exists
    /// ([`Links::shares_relay_with`]).
    pub(crate) present: Mutex<Present>,
    /// What strangers' introduction links may carry
    /// ([`Links::set_introductions`]); `None`: this device takes none.
    pub(crate) introductions: Arc<crate::introduce::Served>,
    /// The pairing codes this device's CAs have open ([`Links::set_pairing_codes`]): while
    /// one is, a stranger's introduction link is taken too; `None`: it makes no codes.
    pub(crate) pairing_codes: Mutex<Option<Arc<dyn crate::introduce::PairingCodes>>>,
    /// The space groups the host says this device follows
    /// ([`Links::set_followed_groups`]): what a relay this device uses is
    /// told in the hello. Sorted, distinct, each a valid group, at most
    /// [`FOLLOWED_GROUPS_MAX`](ndn_security::FOLLOWED_GROUPS_MAX).
    pub(crate) followed_groups: Mutex<Vec<Name>>,
    /// The addresses of peers this device dialled by key from a code's link
    /// hint ([`Links::dial_by_key`]), in the order tried: their paths.
    pub(crate) introduced: Mutex<HashMap<PeerId, Vec<SocketAddr>>>,
    /// The peers dialled with no key to expect ([`Links::dial_first`]) that
    /// have not been made again since this device came to hold their
    /// namespace: their hello is empty, as an enrollment link's is (nothing
    /// of this device is shown to a party no key vouches for). Each keeps
    /// the hello its party sent, judged once this device holds the namespace
    /// ([`Links::judge_first_contact`]), and whether it reached a relay of
    /// that namespace.
    pub(crate) first_contacts: Mutex<HashMap<PeerId, crate::introduce::FirstContactState>>,
    /// The dials that ask who has a key nobody here knows.
    #[cfg(feature = "collections")]
    pub(crate) asked: Mutex<HashMap<PeerId, crate::anew::Asked>>,
    /// The codes of servers: this device's own while it waits to become a Hub, and those it dials.
    #[cfg(feature = "pairing")]
    pub(crate) hubs: Mutex<crate::hub::Hubs>,
    /// What a proof is checked against while no code is open here.
    #[cfg(feature = "pairing")]
    pub(crate) no_hub_secret: [u8; 16],
    /// The trust contexts' versions kept here, as proofs are made of them.
    pub(crate) lines: crate::line_proof::Lines,
    /// The peers a code's dial added whose link was closed to be made again
    /// because this device came to hold their namespace: the party that
    /// answers the redial must show a certificate of it
    /// ([`Judge::relinked`](crate::admission::Judge)).
    pub(crate) relinked: Mutex<HashSet<PeerId>>,
    /// The entries of the dials to a place a device says it is at
    /// ([`Links::dial_known`]): no record of the memory's.
    pub(crate) hinted: Mutex<HashSet<PeerId>>,
    /// Each peer's link state ([`Links::watch`]) and the observers of the
    /// links' events.
    pub(crate) states: LinkStates,
    /// What this device remembers of its peers ([`Links::remember`]).
    pub(crate) memory: OnceLock<Arc<crate::memory::Memory>>,
    /// Whether this device is online ([`Links::set_online`]).
    pub(crate) online: crate::online::Online,
    /// What stops the running address watcher ([`Links::watch_addresses`]).
    pub(crate) address_watch: Mutex<Option<CancellationToken>>,
    /// What stops the task that follows a device's joined folders
    /// ([`LinkHints::serve`](crate::LinkHints::serve)): there is one at most.
    #[cfg(any(feature = "introductions", feature = "collections"))]
    pub(crate) joined_follow: Mutex<Option<CancellationToken>>,
    pub(crate) cancel: CancellationToken,
    /// Every task these links run ([`Tasks::spawn`](crate::tasks::Tasks::spawn)).
    pub(crate) tasks: crate::tasks::Tasks,
    /// The test-only fault layer's plan, shared by every link's face.
    #[cfg(feature = "fault-injection")]
    pub(crate) faults: Arc<crate::fault::FaultLayer>,
}

impl Links {
    /// Start: accept links on the socket when it listens, dial each peer
    /// that has a path (as its mode says), use the relays the namespaces
    /// advertise, punch direct paths to the peers reached through a relay
    /// and to members met at one, take the punches of others, hold
    /// Interests for on-demand links and sleeping devices, and close links
    /// a newly adopted trust context revokes. Everything stops at `cancel`
    /// (or at [`Links::shutdown`], which ends a child of it and leaves
    /// `cancel` alone): every task is tracked by `tasks` (the holder's
    /// tracker), so a holder that cancelled, closed it and waited for it
    /// knows none still runs.
    pub fn start(setup: LinkSetup, cancel: CancellationToken, tasks: &TaskTracker) -> Arc<Self> {
        let cancel = cancel.child_token();
        let tasks = crate::tasks::Tasks::new(cancel.clone(), tasks);
        let links = Arc::new(Self {
            key: setup.key,
            trust: setup.trust,
            faces: setup.faces,
            paths: setup.paths,
            candidates: setup.candidates,
            peers: Peers::new(setup.peers),
            transport: setup.transport,
            socket: setup.socket,
            dialers: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
            table: LinkTable::default(),
            dial_turns: DialTurns::default(),
            enrollment_slots: EnrollmentSlots::default(),
            news_slots: EnrollmentSlots::of_news(),
            again_slots: EnrollmentSlots::of_asking_again(),
            direct: Direct::default(),
            reliability: setup.reliability,
            signal: OnceLock::new(),
            waiting: OnceLock::new(),
            relay_options: setup.relays,
            service: setup.service,
            quotas: QuotaState::default(),
            scope_counts: Arc::default(),
            grants: Grants::default(),
            departures: Departures::default(),
            direct_options: setup.direct,
            ctls: Mutex::new(HashMap::new()),
            active: AtomicBool::new(false),
            dismissed: Mutex::new(HashSet::new()),
            sleepers: Sleepers::default(),
            members: Mutex::new(HashMap::new()),
            present: Mutex::default(),
            introductions: Arc::default(),
            pairing_codes: Mutex::new(None),
            followed_groups: Mutex::new(Vec::new()),
            introduced: Mutex::new(HashMap::new()),
            lines: Default::default(),
            first_contacts: Mutex::new(HashMap::new()),
            #[cfg(feature = "collections")]
            asked: Mutex::default(),
            #[cfg(feature = "pairing")]
            hubs: Mutex::default(),
            #[cfg(feature = "pairing")]
            no_hub_secret: {
                let mut secret = [0; 16];
                getrandom::getrandom(&mut secret).expect("the system's random source");
                secret
            },
            relinked: Mutex::new(HashSet::new()),
            hinted: Mutex::default(),
            states: LinkStates::default(),
            memory: OnceLock::new(),
            online: crate::online::Online::default(),
            address_watch: Mutex::new(None),
            #[cfg(any(feature = "introductions", feature = "collections"))]
            joined_follow: Mutex::new(None),
            cancel,
            tasks,
            #[cfg(feature = "fault-injection")]
            faults: Arc::default(),
        });
        #[cfg(feature = "fault-injection")]
        crate::fault::notice();
        let _ = links.signal.set(Signal::start(&links));
        let _ = links.waiting.set(Waiting::start(&links));
        links.take_punches();
        links.spawn_grant_expiry();
        links.spawn_certificate_expiry();
        links.watch_addresses(crate::netwatch::AddressWatch::default());

        let weak = Arc::downgrade(&links);
        links.trust.keyring().on_revocation(move |ctx, _| {
            if let Some(links) = weak.upgrade() {
                links.revoked(ctx);
            }
        });
        // A new version may advertise other relays or pair other roles. The
        // keyring may adopt on any thread: the work goes to this runtime. The
        // CA routes are judged again against it at once.
        let weak = Arc::downgrade(&links);
        links.trust.keyring().on_adoption(move |ctx| {
            if let Some(links) = weak.upgrade() {
                let ns = ctx.namespace().clone();
                links.ca_routes_ended(links.table.end_ca_routes(|c| c.ended_by(ctx)));
                let tasks = links.tasks.clone();
                tasks.spawn(async move {
                    links.sync_namespace_relays();
                    links.followed_changed();
                    links.announce_all();
                    links.relink_identified().await;
                    links.table.relink_news(&ns);
                });
            }
        });
        // Every socket accepts: a listening one any link, a dial-only one
        // the direct paths of its punches.
        if let Some(socket) = &links.socket {
            links.spawn(accept_loop(Arc::downgrade(&links), Arc::clone(socket)));
        }
        for (id, peer) in links.peers.iter() {
            links.run_peer(id, &peer);
        }
        links.sync_namespace_relays();
        links
    }

    /// Tell every linked device that this one is shutting down.
    /// The link memory ([`Links::remember`]) is written to its store first.
    /// Then everything stops: on return no task of these links runs, no
    /// face or route of a link is left with the host's [`FaceSink`], and
    /// every socket of the links is closed, whoever still holds these links:
    /// the address of the host's link socket can be bound again
    /// ([`LinkEndpoint::close`]). The links dial nothing from the moment
    /// their peers are told. The host's token given to [`Links::start`] is
    /// not cancelled.
    ///
    /// [`ShutdownRefused`] when called from a task of these links (a
    /// callback or observer they run): it would wait for itself; nothing is
    /// stopped.
    pub async fn shutdown(&self) -> Result<(), ShutdownRefused> {
        if self.tasks.in_own_task() {
            return Err(ShutdownRefused);
        }
        self.flush_memory().await;
        let text = "the device is shutting down; it links again when it is back";
        let grace = Duration::from_secs(1);
        let dialers: Vec<_> = {
            let dialers = self.dialers.lock();
            self.stopping.store(true, Ordering::SeqCst);
            dialers.values().cloned().collect()
        };
        for endpoint in self.socket.iter().chain(dialers.iter()) {
            endpoint.close(CloseReason::Shutdown, text, grace).await;
        }
        self.tasks.stop().await;
        Ok(())
    }

    /// Run `fut` as a task of these links ([`Tasks::spawn`](crate::tasks::Tasks::spawn)).
    pub(crate) fn spawn(&self, fut: impl Future<Output = ()> + Send + 'static) {
        self.tasks.spawn(fut);
    }

    /// This device's link key or its memberships changed (it enrolled in a
    /// namespace, a membership ended, or it links with another key now):
    /// close each enrollment link for a namespace it now holds a
    /// certificate in, and each full link whose hello showed other
    /// namespaces than it holds now, and dial them again (a link the other
    /// device dialled, it dials again); dial again now each peer whose last
    /// dial failed, which may have refused the device it was then; take
    /// punches under each of its names; use the relays its namespaces
    /// advertise.
    pub fn identities_changed(self: &Arc<Self>) {
        let certificates: Vec<Name> = self
            .judge()
            .own_certificates()
            .into_iter()
            .map(|(cert, _)| (*cert.name).clone())
            .collect();
        self.table.relink_enrolled(&certificates);
        self.table.relink_changed(&self.shown_namespaces());
        self.take_punches();
        self.sync_namespace_relays();
        self.followed_changed();
        for (id, _) in self.peers.iter() {
            let ctl = self.ctl(id);
            if ctl.failing() {
                ctl.kick();
            }
            self.route_demand(id);
        }
    }

    /// This device lets those of `ns` ask to be let in again from now on
    /// (`ndn_cert::asked_again`), and didn't before: a device that a recovery cut off and that
    /// has a link for `ns`'s news alone links again, and gets one it can ask over.
    pub fn asks_opened(&self, ns: &Name) {
        self.table.relink_news(ns);
    }

    /// The namespaces this device follows (or holds a certificate in), or the
    /// space groups it follows, changed: a trust context was adopted, a
    /// membership began or ended, the host forgot a context, or the host gave
    /// other groups ([`Links::set_followed_groups`], which calls this). Each
    /// link path to a relay this device uses routes the namespaces it routes
    /// over that relay now (`relay_routed_namespaces`): one followed later is
    /// routed at once, one no longer followed loses its route; an on-demand
    /// relay that is down routes them to the waiting face. Called on every
    /// adoption and identity change; a host calls it after
    /// [`Keyring::forget`]. A relay whose link was told other followed groups
    /// in the hello
    /// ([`LinkHello::follows`](ndn_face_quic::LinkHello::follows)) is linked
    /// again to tell it these, as for a change of memberships.
    ///
    /// [`Keyring::forget`]: ndn_security::Keyring::forget
    pub fn followed_changed(&self) {
        let judge = self.judge();
        let routed: HashMap<PeerId, Vec<Name>> = self
            .peers
            .iter()
            .into_iter()
            .filter(|(_, p)| p.relay_use.is_some() && p.routes.is_none())
            .map(|(id, p)| (id, judge.relay_routed_namespaces(&p)))
            .collect();
        // A relay is told the namespaces this device follows in its hello:
        // one whose hello told others is linked again to tell the new ones.
        self.table
            .relink_followed(|id| self.peers.get(id).and_then(|p| judge.told_follows(&p)));
        for change in self.table.reroute_relays(|id| routed.get(&id).cloned()) {
            if !change.removed.is_empty() {
                self.faces.remove_routes(change.face, &change.removed);
            }
            if !change.added.is_empty() {
                self.faces.add_routes(change.face, &change.added);
            }
            tracing::info!(
                target: "face.quic",
                face = change.face.0,
                added = ?change.added.iter().map(|r| r.prefix.to_string()).collect::<Vec<_>>(),
                removed = ?change.removed.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                "the namespaces routed over a relay changed"
            );
        }
        for id in routed.keys() {
            self.route_demand(*id);
        }
    }

    /// The folders this device joined, and the namespaces of the folder's
    /// other writers its link to each inviter routes (SHAPES-R9 §A): the set
    /// is replaced whole. A route toward each namespace, and, for a folder the
    /// device writes in ([`JoinedRoutes::push`]: not for a reader-role joiner),
    /// one toward its sync group (`<ns>/32=sync`: a forwarder holding a local
    /// registration of the group would shadow the namespace's route for its
    /// names), is installed over the
    /// **full, identified link of the inviter's key** (its handshake proved
    /// that key, an identity that validates in the folder's owner namespace
    /// admitted it, and it is no enrollment, introduction or departure link)
    /// at [`JOINED_ROUTE_COST`](crate::policy::JOINED_ROUTE_COST) (above every
    /// route of a real path to the same prefix), and over no other link; a
    /// route the set no
    /// longer lists is removed, and a link that ends takes its routes with its
    /// face. A link made after this call gets its routes when it is up; a link
    /// made only to introduce gets them once it is made again as a full link.
    /// Idempotent, never blocks, bounded
    /// ([`JOINED_ROUTES_MAX`](crate::policy::JOINED_ROUTES_MAX) distinct
    /// prefixes in all, [`JOINED_FOLDERS_MAX`](crate::policy::JOINED_FOLDERS_MAX)
    /// folders, each inviter key an equal share of both; a prefix over or under
    /// `/localhost` or `/localhop`, or the root, is never routed: the excess
    /// is dropped with a warning that says why).
    ///
    /// A route is a path, not a right: the inviter's own filter decides what
    /// crosses it. `LinkHints::serve` (feature `introductions`) calls this
    /// from the device's joined folders and again at every change of them; a
    /// host whose link key is not its device key calls it itself, with the
    /// link key of each folder's inviter. The forwarder is told while the link
    /// table is locked: a [`FaceSink`] must not call back into [`Links`] from
    /// `add_routes` or `remove_routes`.
    pub fn set_joined_routes(&self, routes: Vec<JoinedRoutes>) {
        self.reroute_joined(Some(JoinedSet::bounded(routes)));
    }

    /// The same for the collections of this device ([`CollectionPaths`],
    /// ndn-rs join.md §6), replaced whole: the paths to each inviter, and
    /// those to this person's other devices. `LinkHints::serve_collections`
    /// (feature `collections`) calls it at every change.
    pub fn set_collection_paths(&self, paths: CollectionPaths) {
        self.reroute_joined(Some(JoinedSet::of_collections(paths)));
    }

    /// Every grant's routes again, for the links up now: which of them a
    /// grant has depends on what the host serves.
    #[cfg(feature = "collections")]
    pub(crate) fn route_grants(&self) {
        for grant in self.grants() {
            self.route_grant_groups(&grant.key);
        }
    }

    /// Install and remove the joiner's routes each full link path is owed now
    /// (`set`, when given, replaces the set). The forwarder is told while the
    /// table is locked ([`LinkTable::reroute_joined`]).
    fn reroute_joined(&self, set: Option<JoinedSet>) {
        self.table.reroute_joined(set, |change| {
            if !change.removed.is_empty() {
                self.faces.remove_routes(change.face, &change.removed);
            }
            if !change.added.is_empty() {
                self.faces.add_routes(change.face, &change.added);
            }
            tracing::info!(
                target: "face.quic",
                face = change.face.0,
                added = ?change.added.iter().map(|r| r.prefix.to_string()).collect::<Vec<_>>(),
                removed = ?change.removed.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                "the namespaces routed over the link of a folder's inviter changed"
            );
        });
    }

    /// The namespaces owning the spaces of `entries`, for
    /// those the data layer gives a sync group ([`Introductions::sync_group`]).
    fn granted_owners(&self, entries: &[crate::Grant]) -> Vec<Name> {
        let surface = &self.introductions;
        entries
            .iter()
            .filter(|entry| surface.sync_group(&entry.folder).is_some())
            .filter_map(|entry| crate::grants::folder_namespace(&entry.folder))
            .collect()
    }

    /// What the entries of `who` route over its link beside what `have`
    /// does: the sync group of each owner, and what a collection asks its
    /// people for ([`collection_grant_routes`]).
    fn grant_routes(&self, who: Who, have: &[crate::host::Route]) -> Vec<crate::host::Route> {
        let entries = self.rights(who).now();
        let mut routes = grant_group_routes(&self.granted_owners(&entries), have);
        let more = collection_grant_routes(&entries, &[have, &routes].concat());
        routes.extend(more);
        routes
    }

    /// An entry was added for `key` while its link may be up: the link a
    /// grant admitted routes the group of the new entry's owner at once (two
    /// people who invited each other share one link, made for the first
    /// entry). The forwarder is told while the link table is locked.
    pub(crate) fn route_grant_groups(&self, key: &KeyFingerprint) {
        let routes = self.grant_routes(self.table.who(key), &[]);
        if routes.is_empty() {
            return;
        }
        self.table.add_routes(key, &routes, true, |face, added| {
            self.faces.add_routes(face, added);
            tracing::info!(
                target: "face.quic",
                face = face.0,
                added = ?added.iter().map(|r| r.prefix.to_string()).collect::<Vec<_>>(),
                "a grant for another space was made: the owner's sync group is routed over the link"
            );
        });
    }

    /// The namespaces this device shows in a hello: the one of its link
    /// key's certificate and each of its memberships', sorted.
    pub(crate) fn shown_namespaces(&self) -> Vec<Name> {
        let judge = self.judge();
        let mut shown: Vec<Name> = judge
            .own_certificates()
            .into_iter()
            .filter_map(|(cert, m)| match m {
                Some(m) => Some(m.namespace),
                None => device_of(&cert.name).map(|d| judge.namespace_of(&d)),
            })
            .collect();
        shown.sort();
        shown.dedup();
        shown
    }

    /// A newly adopted trust context revokes certificates: close the paths
    /// it leaves with no identity, and those their key alone holds up, or a
    /// peer entry for their key alone, when a certificate this device knows
    /// says it is revoked; a path another membership still admits loses that
    /// membership's routes and presence. A revoked device asleep here is held
    /// for no more.
    fn revoked(&self, ctx: &Arc<ndn_security::SignedTrustContext>) {
        self.table
            .close_revoked_keys(|key, by_key, peer, identities, dialed| {
                self.judge()
                    .key_ended(key, by_key, peer, identities, dialed)
            });
        self.dropped(self.table.close_revoked(ctx));
        self.turn_away_sleepers();
    }

    /// What a link that stays loses with an identity taken from it (revoked or
    /// lapsed): the identity's routes and presence.
    fn dropped(&self, dropped: Vec<crate::table::Dropped>) {
        if !dropped.is_empty() {
            // The joiner's routes rest on an identity too.
            self.reroute_joined(None);
        }
        for dropped in dropped {
            let (face, prefixes) = &dropped.routes;
            if !prefixes.is_empty() {
                self.faces.remove_routes(*face, prefixes);
            }
            self.faces.side_remove_face(*face);
            if let Some(handle) = &dropped.handle {
                handle.send_presence(&ndn_face_quic::Presence {
                    namespace: dropped.namespace.clone(),
                    devices: Vec::new(),
                });
            }
            self.announce_presence(&dropped.namespace);
        }
    }

    /// The CA endpoint routes links lost (a CA certificate lapsed, or an
    /// adopted version names the endpoint no longer or revokes the CA
    /// certificate): taken from the forwarder; the links stay.
    fn ca_routes_ended(&self, gone: Vec<(FaceId, Vec<Name>)>) {
        for (face, prefixes) in &gone {
            self.faces.remove_routes(*face, prefixes);
        }
    }

    /// Starts the one task that ends the links of lapsed certificates: the
    /// certificate that admitted a link was valid at its hello, and a link that
    /// stands for longer than that keeps an identity it no longer has, so the
    /// task sleeps until the first NotAfter of the identities and CA holdings of
    /// the live links (a minute at most at a time, the wall clock read again at
    /// each wake: [`SLEEP_MAX`](crate::grants)) and wakes when a link is admitted.
    /// A link closed says which certificate lapsed and what to do
    /// ([`Identity::lapse`]); a lapsed CA certificate takes only its endpoint's
    /// route ([`CaHolding::lapse`](crate::admission::CaHolding::lapse)).
    pub(crate) fn spawn_certificate_expiry(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let cancel = self.cancel_token().clone();
        self.spawn(async move {
            loop {
                let Some(links) = weak.upgrade() else { return };
                // A moment past the NotAfter: a certificate is valid at it.
                let next = links
                    .table
                    .next_lapse()
                    .map(|at| at + Duration::from_millis(1));
                let sleep = async {
                    match crate::grants::sleep_for(next, SystemTime::now()) {
                        Some(wait) => tokio::time::sleep(wait).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let wake = links.table.lapse_wake();
                let woken = wake.notified();
                drop(links);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    // Registrations may come faster than a timer ends: none skips what is due.
                    () = woken => {}
                    () = sleep => {}
                }
                let Some(links) = weak.upgrade() else { return };
                let now = SystemTime::now();
                links.dropped(links.table.close_lapsed(now));
                links.ca_routes_ended(links.table.end_ca_routes(|c| c.lapse(now)));
            }
        });
    }

    /// This device's links now: each device, its paths, and its direct
    /// path's state.
    pub fn report(&self) -> LinkReport {
        let views = self.table.views();
        let entries = self.direct.entries();
        let mut used = vec![false; views.len()];
        let mut links = Vec::new();
        let direct_status = |whom: Whom, paths: &[PathStatus]| -> DirectStatus {
            let mut status = entries.get(&whom).map(|e| e.status()).unwrap_or_default();
            if let Some(p) = paths.iter().find(|p| p.kind == PathKind::Direct) {
                status = DirectStatus {
                    state: DirectState::Up,
                    detail: Some(direct_up(
                        p.remote.map(|a| a.to_string()).unwrap_or_default(),
                    )),
                    retry_in: None,
                };
            }
            status
        };
        for (id, peer) in self.peers.iter() {
            let learned = entries
                .get(&Whom::Peer(id))
                .and_then(|e| e.key)
                .or(peer.key);
            let at = views
                .iter()
                .position(|v| v.peer == Some(id) || Some(v.fingerprint) == learned);
            let mut paths = Vec::new();
            let mut key = learned;
            let mut device = peer.device.clone();
            if let Some(i) = at {
                used[i] = true;
                paths.extend(views[i].paths.iter().cloned());
                key = Some(views[i].fingerprint);
                device = views[i].device.clone().or(device);
            }
            if let Some(relay) = peer.relay
                && let Some(v) = views.iter().find(|v| v.peer == Some(relay))
                && let Some(p) = v.paths.iter().find(|p| p.kind == PathKind::Link)
            {
                paths.push(PathStatus {
                    kind: PathKind::Relay,
                    via: Some(self.peers.label(relay)),
                    ..p.clone()
                });
            }
            let direct = direct_status(Whom::Peer(id), &paths);
            links.push(LinkStatus {
                label: peer.label.clone(),
                key,
                device,
                paths,
                direct,
                peer: Some(id),
                mode: Some(peer.mode),
                relay: self.relay_status(id, &peer),
                down: self.why_down(id, &peer),
                asleep: key.and_then(|k| self.asleep_status(&k)),
                granted: at
                    .and_then(|i| views[i].granted.as_ref())
                    .map(|g| self.grant_of_link(g)),
                side: at.map(|i| views[i].side).unwrap_or_default(),
            });
        }
        for (i, v) in views.iter().enumerate() {
            if used[i] {
                continue;
            }
            links.push(LinkStatus {
                label: v
                    .device
                    .as_ref()
                    .map_or_else(|| format!("key {}", v.fingerprint), ToString::to_string),
                key: Some(v.fingerprint),
                device: v.device.clone(),
                paths: v.paths.clone(),
                direct: direct_status(Whom::Key(v.fingerprint), &v.paths),
                peer: None,
                mode: None,
                relay: None,
                down: None,
                asleep: None,
                granted: v.granted.as_ref().map(|g| self.grant_of_link(g)),
                side: v.side,
            });
        }
        for (whom, entry) in &entries {
            let Whom::Key(fp) = whom else { continue };
            if links.iter().any(|l| l.key == Some(*fp)) {
                continue;
            }
            links.push(LinkStatus {
                label: entry.label.clone(),
                key: Some(*fp),
                device: entry.device.clone(),
                paths: Vec::new(),
                direct: entry.status(),
                peer: None,
                mode: None,
                relay: None,
                down: None,
                asleep: self.asleep_status(fp),
                granted: None,
                side: SideStats::default(),
            });
        }
        for (fp, device) in self.sleepers() {
            if links.iter().any(|l| l.key == Some(fp)) {
                continue;
            }
            links.push(LinkStatus {
                label: device
                    .as_ref()
                    .map_or_else(|| format!("key {fp}"), ToString::to_string),
                key: Some(fp),
                device,
                paths: Vec::new(),
                direct: DirectStatus::default(),
                peer: None,
                mode: None,
                relay: None,
                down: None,
                asleep: self.asleep_status(&fp),
                granted: None,
                side: SideStats::default(),
            });
        }
        LinkReport {
            key: self.my_fingerprint(),
            probes_sent: self
                .direct
                .probes_sent
                .load(std::sync::atomic::Ordering::Relaxed),
            punches_refused: self
                .direct
                .refused
                .load(std::sync::atomic::Ordering::Relaxed),
            serve: self.service.serve.detail(),
            held_total: self.waiting.get().map_or(0, |w| w.total(true)),
            wakes_sent: self
                .sleepers
                .wakes_sent
                .load(std::sync::atomic::Ordering::Relaxed),
            frames_over_rate: self.scope_counts.over_rate(),
            congestion_nacks: self.scope_counts.congestion_nacks(),
            links,
            grants: self.grants(),
            memory: self.memory_report(),
            fault_injection: self.fault_report(),
        }
    }

    pub(crate) fn faces(&self) -> &Arc<dyn FaceSink> {
        &self.faces
    }

    pub(crate) fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    pub(crate) fn signal(&self) -> &Arc<Signal> {
        self.signal
            .get()
            .expect("the signalling face starts with the links")
    }

    pub(crate) fn waiting(&self) -> &Arc<Waiting> {
        self.waiting
            .get()
            .expect("the waiting face starts with the links")
    }

    /// This device's names, one per certificate it holds (its link key's
    /// first).
    pub(crate) fn own_devices(&self) -> Vec<Name> {
        self.judge().own_devices()
    }

    /// Route the punches to each of this device's names to the signalling
    /// face.
    fn take_punches(&self) {
        let Some(signal) = self.signal.get() else {
            return;
        };
        for device in self.own_devices() {
            signal.take_punches_for(self, &device);
        }
    }

    pub(crate) fn judge(&self) -> Judge<'_> {
        Judge {
            trust: self.trust.as_ref(),
            peers: &self.peers,
            relinked: &self.relinked,
            introduced: &self.introduced,
            first_contacts: &self.first_contacts,
            serve: &self.service.serve,
            quotas: &self.quotas,
            grants: &self.grants,
            departures: &self.departures,
            introductions: Some(Arc::clone(&self.introductions) as _),
            pairing_codes: self.pairing_codes.lock().clone(),
            followed_groups: &self.followed_groups,
            memory: self.memory.get().map(Arc::as_ref),
            own_key: self.key.current().ok().map(|k| k.key_name().clone()),
            lines: &self.lines,
            news_need_proof: crate::policy::NEWS_NEED_PROOF,
            from: std::net::Ipv4Addr::UNSPECIFIED.into(),
        }
    }

    /// The endpoint to dial `addr` from: the host's link socket when it has
    /// that address family (so the other device sees one address for this
    /// one, the one the host bound), else a dial-only socket per family on
    /// an address the system picks (which accepts only the direct paths of
    /// its punches). None once the links are shutting down.
    pub(crate) fn endpoint_for(
        self: &Arc<Self>,
        addr: SocketAddr,
    ) -> Result<Arc<LinkEndpoint>, LinkError> {
        let mut dialers = self.dialers.lock();
        if self.stopping.load(Ordering::SeqCst) {
            return Err(LinkError::Connect("the links are shutting down".into()));
        }
        let v4 = addr.ip().to_canonical().is_ipv4();
        if let Some(socket) = &self.socket
            && socket
                .local_addr()
                .is_ok_and(|l| l.is_ipv4() == v4 || l.ip().is_unspecified() && l.is_ipv6())
        {
            return Ok(Arc::clone(socket));
        }
        if let Some(endpoint) = dialers.get(&v4) {
            return Ok(Arc::clone(endpoint));
        }
        let bind: SocketAddr = if v4 {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let endpoint = Arc::new(LinkEndpoint::bind(
            bind,
            Arc::clone(&self.key),
            &self.transport,
            false,
        )?);
        dialers.insert(v4, Arc::clone(&endpoint));
        endpoint.set_accepting(self.is_online());
        self.spawn(accept_loop(Arc::downgrade(self), Arc::clone(&endpoint)));
        Ok(endpoint)
    }

    pub(crate) fn my_fingerprint(&self) -> Option<KeyFingerprint> {
        self.key.current().ok().map(|k| k.fingerprint())
    }

    /// Run a handshaken connection to its end: exchange hellos, decide,
    /// admit (or refuse), and register the link or its direct path.
    /// Returns the path's handle once it is up.
    ///
    /// Of two links between two devices both close the same one, and either
    /// may be first. A dial that the other device closed for the link that is
    /// up here ends as one this device closed for it ([`link_exists`]).
    pub(crate) async fn establish(
        self: &Arc<Self>,
        hs: Handshaken,
        origin: Origin,
    ) -> Result<LinkHandle, NotLinked> {
        let key = hs.peer_key().fingerprint();
        self.establish_or_refuse(hs, origin).await.map_err(|e| {
            let replaced = matches!(
                e.error,
                LinkError::Refused {
                    reason: Some(CloseReason::Replaced),
                    ..
                }
            );
            if replaced && matches!(origin, Origin::Dialed(_)) && self.table.stands_for_dial(&key) {
                let exists = LinkDetail::new(code::LINK_EXISTS, ALREADY_LINKED);
                return NotLinked {
                    detail: e.detail.caused_by(exists),
                    error: e.error,
                };
            }
            e
        })
    }

    async fn establish_or_refuse(
        self: &Arc<Self>,
        mut hs: Handshaken,
        origin: Origin,
    ) -> Result<LinkHandle, NotLinked> {
        let remote = hs.remote_address();
        if !self.is_online() {
            // Closed on its way in: the handshake began before this device
            // went offline.
            let detail = crate::online::offline_detail();
            tracing::info!(target: "face.quic", %remote, "refused a link: {}", detail.text);
            hs.refuse(CloseReason::Shutdown, &detail.text);
            return Err(NotLinked::refused_here(CloseReason::Shutdown, detail));
        }
        let peer_fp = hs.peer_key().fingerprint();
        // One connection at a time is made to a device this one dials, through the
        // registration of its link ([`DialTurns`]): the dial that waited for another's turn and
        // finds that link up is the second of a pair made together, and the first stays. So does
        // a link that is up when a code's or the memory's dial comes to its turn, waited or not:
        // those dial a device that has no link, and one came up during the handshake; and one that
        // is the dialling entry's own, made meanwhile by the memory's dial ([`Self::dials_for`]):
        // it is in use, and the second would be no other. The second is
        // refused here, before its hello, so the device that accepted it never has the two to
        // choose between.
        let dial_turn = match origin {
            Origin::Dialed(id) => {
                let (turn, waited) = self.dial_turns.take(peer_fp).await;
                let own = || self.table.link_to(id).is_some_and(|link| !link.is_closed());
                if (waited || !self.is_hosts(id) || own()) && self.table.has_dialed_link(&peer_fp) {
                    hs.refuse(CloseReason::Replaced, ALREADY_LINKED);
                    return Err(NotLinked::refused_here(
                        CloseReason::Replaced,
                        LinkDetail::new(code::LINK_EXISTS, ALREADY_LINKED),
                    ));
                }
                Some(turn)
            }
            _ => None,
        };
        // A direct path is named by both hellos: the dialer's punch session,
        // and the session the listener punches with that key.
        let session = match origin {
            Origin::Direct(session) => Some(session),
            Origin::Accepted => self.direct.session_with(peer_fp),
            Origin::Dialed(_) => None,
        };
        // Dialling a relay of a namespace this device is not in (it names
        // the relay's device, not its key), this device links for its
        // enrollment only and sends no certificate: one of another namespace
        // would have the relay refuse it as a device it does not serve. A
        // first contact (no key to expect, `dial_first`) is a party nothing
        // vouches for yet, whoever holds the address: it is sent no
        // certificate and no membership either, and sees the full hello only
        // on the link made again once this device holds its namespace. So is
        // whoever answers with another key than a device had.
        #[cfg(feature = "collections")]
        let asked_for = match origin {
            Origin::Dialed(id) => self.asked_for(id),
            _ => None,
        };
        #[cfg(not(feature = "collections"))]
        let asked_for: Option<Name> = None;
        let asks = asked_for.is_some();
        // A server is told who dials it once it has proved its code.
        #[cfg(feature = "pairing")]
        let hub_proof = match origin {
            Origin::Dialed(id) => self.hub_proof(&hs, id).transpose(),
            _ => None,
        };
        #[cfg(not(feature = "pairing"))]
        let hub_proof: Option<Result<bytes::Bytes, LinkError>> = None;
        let hub_proof = match hub_proof {
            None => None,
            Some(Ok(proof)) => Some(proof),
            Some(Err(e)) => return Err(e.into()),
        };
        let enrolling = match origin {
            Origin::Dialed(id) => {
                asks || hub_proof.is_some()
                    || self.first_contacts.lock().contains_key(&id)
                    || self.peers.get(id).is_some_and(|p| {
                        let judge = self.judge();
                        p.key.is_none()
                            && p.device.as_ref().is_some_and(|d| {
                                judge.own_role_in(&judge.namespace_of(d)).is_none()
                            })
                    })
            }
            _ => false,
        };
        let channel = match hs.channel_binding() {
            Ok(channel) => channel,
            Err(e) => {
                let detail = LinkDetail::new(
                    code::BINDING_UNAVAILABLE,
                    format!("this device cannot bind its memberships to the link: {e}"),
                )
                .with("error", &e);
                hs.refuse(CloseReason::Protocol, &detail.text);
                return Err(NotLinked::refused_here(CloseReason::Protocol, detail));
            }
        };
        // Whoever looks for news of a person shows that it knows their trust context: this device's
        // own, or that of who is asked for. A device that asks to be let in again shows nothing, nor
        // does one that was cut off: the news alone wouldn't let it in.
        let side = match origin {
            Origin::Dialed(_) | Origin::Direct(_) => Side::Dials,
            Origin::Accepted => Side::Listens,
        };
        let proofs_of = |person: &Name| {
            let trust = self.trust.as_ref();
            self.lines.proofs(trust, person, side, &channel)
        };
        // When dialling an unauthenticated first contact / enrollment link (not a Hub code or
        // recovery news ask), name the target namespace in the hello so an open community relay
        // serving that namespace can route strictly scoped enrollment traffic toward it.
        let target_for = |origin: &Origin| -> Option<Name> {
            let Origin::Dialed(id) = origin else {
                return None;
            };
            let p = self.peers.get(*id)?;
            let raw = p.device.clone().or_else(|| {
                p.unidentified_routes
                    .as_ref()
                    .and_then(|r| r.first().cloned())
            })?;
            let c = raw.components();
            let ns = if c.len() >= 3
                && matches!(
                    c[c.len() - 2].value.as_ref(),
                    b"admin" | b"member" | b"guest" | b"node"
                ) {
                Name::from_components(c[..c.len() - 2].iter().cloned())
            } else if c.len() >= 2 && c[c.len() - 1].value.as_ref() == b"CA" {
                Name::from_components(c[..c.len() - 1].iter().cloned())
            } else {
                raw
            };
            ndn_face_quic::check_enrollment_target(&ns)
                .ok()
                .map(|()| ns)
        };
        let (ours, shown, told) = if enrolling {
            let enrollment_target = if hub_proof.is_none() && asked_for.is_none() {
                target_for(&origin)
            } else {
                None
            };
            (
                LinkHello {
                    direct_path: session,
                    line_proofs: asked_for.as_ref().map(proofs_of).unwrap_or_default(),
                    hub_proof,
                    enrollment_target,
                    ..LinkHello::default()
                },
                Vec::new(),
                None,
            )
        } else {
            // Bound to the key this connection's handshake presented, not
            // one the device switched to since.
            let memberships =
                own_memberships(self.trust.as_ref(), hs.local_key(), &channel, None).await;
            // A relay this device uses is told the namespaces it follows,
            // so that it routes their sync groups here (ndn-link.md §10).
            let relay = match origin {
                Origin::Dialed(id) => Some(self.dials_for(id, &peer_fp)),
                // Who it is is not known yet, and an entry for a revoked key may be one that counts for nothing.
                Origin::Accepted if self.judge().revoked_key(&peer_fp).is_some() => None,
                Origin::Accepted => self.peers.find(peer_fp, None),
                Origin::Direct(_) => None,
            };
            let told = relay
                .and_then(|id| self.peers.get(id))
                .and_then(|p| self.judge().told_follows(&p));
            let certificates = hello_chain(self.trust.as_ref());
            let enrollment_target =
                if certificates.is_empty() && hub_proof.is_none() && asked_for.is_none() {
                    target_for(&origin)
                } else {
                    None
                };
            let own = self.judge().own_devices();
            let own = own.first().filter(|_| !certificates.is_empty());
            let own = own.map(|device| self.judge().namespace_of(device));
            (
                LinkHello {
                    certificates,
                    line_proofs: own.as_ref().map(proofs_of).unwrap_or_default(),
                    memberships,
                    follows: told.clone().unwrap_or_default(),
                    direct_path: session,
                    enrollment_target,
                    ..LinkHello::default()
                },
                self.shown_namespaces(),
                told,
            )
        };
        let theirs = hs.exchange_hello(&ours, MESSAGE_DEADLINE).await?;
        let refuse = |hs: Handshaken, reason: CloseReason, detail: LinkDetail| {
            tracing::warn!(
                target: "face.quic",
                %remote,
                key = %peer_fp,
                reason = ?reason,
                "refused a link: {}",
                detail.text
            );
            hs.refuse(reason, &detail.text);
            NotLinked::refused_here(reason, detail)
        };
        let direct = match (origin, theirs.direct_path) {
            (Origin::Direct(s), Some(t)) if s == t => Some(s),
            (Origin::Direct(s), _) => {
                let detail = LinkDetail::new(
                    code::PATH_NOT_TAKEN,
                    format!(
                        "this device dialled the direct path of punch {} and your device did not take it as one",
                        hex(&s)
                    ),
                )
                .with("session", hex(&s));
                return Err(refuse(hs, CloseReason::PathExpired, detail));
            }
            (_, Some(t)) if session == Some(t) => Some(t),
            (_, Some(t)) => {
                let detail = LinkDetail::new(
                    code::PATH_NO_PUNCH,
                    format!(
                        "this device runs no punch {} with your key (it ended); your device punches again",
                        hex(&t)
                    ),
                )
                .with("session", hex(&t));
                return Err(refuse(hs, CloseReason::PathExpired, detail));
            }
            (_, None) => None,
        };
        let dialed = match origin {
            Origin::Dialed(id) => Some(id),
            _ => None,
        };
        // The hello a first contact's party sent: judged again once this
        // device holds the namespace it was dialled for.
        if let Some(id) = dialed
            && let Some(kept) = self.first_contacts.lock().get_mut(&id)
        {
            kept.hello = Some(crate::introduce::PartyHello {
                key: hs.peer_key().clone(),
                hello: theirs.clone(),
                channel,
            });
        }
        // On a direct path the binding is no secret of the connection's, and no code is proved there.
        #[cfg(feature = "pairing")]
        let mut by_code = match direct {
            Some(_) => None,
            None => match self.hub_half(&mut hs, &theirs, dialed).await {
                Ok(half) => half,
                Err(crate::hub::HubStop::Link(e)) => return Err(e.into()),
                Err(crate::hub::HubStop::Refuse(refusal)) => {
                    return Err(refuse(hs, refusal.reason, refusal.detail));
                }
            },
        };
        #[cfg(feature = "pairing")]
        let proved = by_code.as_mut().and_then(|half| half.admitted.take());
        #[cfg(not(feature = "pairing"))]
        let proved: Option<crate::admission::Admitted> = None;
        let judge = Judge {
            from: remote.ip(),
            ..self.judge()
        };
        let decided = match proved {
            Some(admitted) => Ok(admitted),
            None => judge.decide(hs.peer_key(), &theirs, &channel, dialed).await,
        };
        let mut admitted = match decided {
            Ok(a) => a,
            Err(refusal) => match self.introduction_link(&refusal, peer_fp, origin) {
                Some(a) => a,
                None => {
                    // Woken again it would be refused again.
                    if matches!(origin, Origin::Accepted) && !refusal.reason.is_transient() {
                        self.turn_away(peer_fp);
                    }
                    return Err(refuse(hs, refusal.reason, refusal.detail));
                }
            },
        };
        #[cfg(feature = "collections")]
        if asks
            && let Some(id) = dialed
            && let Some(why) = self.answers(id, &admitted)
        {
            return Err(refuse(hs, CloseReason::Enrolled, why));
        }
        // The host's word on the device, whoever dialled and as whichever entry: turned off, it has no link.
        if let Some(off) = self.link_off(&peer_fp, &admitted.proved, dialed) {
            return Err(refuse(hs, CloseReason::Asleep, off));
        }
        // A dial made as a code's or the memory's entry, of a device the host has an entry for: the link is that
        // entry's, with its routes and its mode, when it is what that entry's own dial would have made: a full hello,
        // telling a relay what this device follows, and a device identified and admitted as the entry's. Else it stays
        // the dial's, and the entry's own dial replaces it.
        if let Some(id) = dialed
            && !self.is_hosts(id)
            && !enrolling
            && !admitted.identities.is_empty()
            && let Some(owner) = {
                let proved: Vec<&Name> = admitted.proved.iter().collect();
                self.hosts_entry(&peer_fp, &proved)
            }
            && let Some(spec) = self.peers.get(owner)
            && judge.told_follows(&spec) == told
            && let Ok(owned) = judge
                .decide(hs.peer_key(), &theirs, &channel, Some(owner))
                .await
            && owned.enrollment.is_none()
            && !owned.identities.is_empty()
        {
            admitted = owned;
        }
        #[cfg(feature = "collections")]
        if admitted.grant.is_some() && direct.is_none() {
            let who = Who::of(peer_fp, &admitted.identities);
            if let Err(full) = self.make_room(&who) {
                return Err(refuse(hs, CloseReason::Busy, full));
            }
        }
        if let Some(session) = direct {
            if admitted.enrollment.is_some() {
                let detail = LinkDetail::new(
                    code::PATH_ENROLLMENT_ONLY,
                    "a direct path carries a full link only, and this device admits you only on an \
                     enrollment link",
                );
                return Err(refuse(hs, CloseReason::Unrecognized, detail));
            }
            if let Some(why) = self.direct_off(&admitted) {
                return Err(refuse(hs, CloseReason::DirectPathsOff, why));
            }
            if !self.direct.claim(&session, peer_fp) {
                let detail = LinkDetail::new(
                    code::PATH_TAKEN,
                    format!("another path of punch {} came up first", hex(&session)),
                )
                .with("session", hex(&session));
                return Err(refuse(hs, CloseReason::Replaced, detail));
            }
        }
        let only_asks_again = matches!(&admitted.enrollment, Some(Enrollment::Relay(of, None))
            if judge.only_asks_again(of, &peer_fp));
        let slots = match &admitted.enrollment {
            Some(Enrollment::Relay(..)) if only_asks_again => Some(&self.again_slots),
            Some(
                Enrollment::Relay(..)
                | Enrollment::OpenRelay(_)
                | Enrollment::Introduction(_)
                | Enrollment::Departure(_),
            ) => Some(&self.enrollment_slots),
            // One this device dialled is asked for by nobody else.
            Some(Enrollment::News(..)) => dialed.is_none().then_some(&self.news_slots),
            _ => None,
        };
        // Anybody may take a place for news, and one who comes while a code is open one of a stranger that asks nothing.
        let takes = match &admitted.enrollment {
            Some(Enrollment::News(..) | Enrollment::Introduction(_)) => true,
            Some(Enrollment::Relay(_, surface)) => surface.is_some() || only_asks_again,
            _ => false,
        };
        let mut reserved = slots.map(|slots| slots.reserve(remote.ip(), takes));
        // Anybody may take the few slots for news. The joiner of an open code, whose key is known
        // here, does without the news then, and has what a stranger with a code has.
        if let (Some(Err(_)), Some(Enrollment::News(_, Some(surface)))) =
            (&reserved, &admitted.enrollment)
        {
            admitted.enrollment = Some(Enrollment::Introduction(surface.clone()));
            reserved = Some(self.enrollment_slots.reserve(remote.ip(), true));
        }
        let slot = match reserved {
            Some(reserved) => match reserved {
                Ok(slot) => Some(slot),
                Err(refusal) => {
                    tracing::warn!(
                        target: "face.quic",
                        %remote,
                        key = %hs.peer_key().fingerprint(),
                        "refused an enrollment link: {}",
                        refusal.detail.text
                    );
                    hs.refuse(refusal.reason, &refusal.detail.text);
                    return Err(NotLinked::refused_here(refusal.reason, refusal.detail));
                }
            },
            None => None,
        };
        // What the link carries is decided before the quota slots move to
        // the link's task: the deciding identity's limits bound it.
        let mut admission = judge.admission_for(&admitted);
        #[cfg(feature = "collections")]
        if admission.scope.is_none()
            && admitted.enrollment.is_none()
            && (admitted.peer).is_some_and(|id| self.introduced.lock().contains_key(&id))
            && let Some(id) = admitted.identity()
            && !(judge.own_devices().iter()).any(|d| d.has_prefix(&id.namespace))
            && !self.hosts_list(&admitted.fingerprint, &id.device)
        {
            let own = admitted.identities.iter().map(|id| id.device.clone());
            let served = Arc::clone(&self.introductions);
            let who = Who::of(admitted.fingerprint, &admitted.identities);
            let scope = judge.dialled_scope(&who, own.collect(), served);
            admission.scope = Some(scope);
        }
        if let Some(scope) = &mut admission.scope {
            scope.counts = Some(Arc::clone(&self.scope_counts));
        }
        #[cfg(feature = "pairing")]
        if let Some(half) = &mut by_code {
            admission.verdict.hub_offer = half.offer.take();
        }
        let terms = judge.terms(&admitted);
        let by_key = judge.rests_on_key(&admitted);
        let dialler = if dialed.is_some() { &ours } else { &theirs };
        let first_contact = direct.is_none() && dialler.certificates.is_empty();
        let quota = (admitted.quota.take(), std::mem::take(&mut admitted.quotas));
        let direction = hs.direction();
        let gone = CancellationToken::new();
        let kind = if direct.is_some() {
            PathKind::Direct
        } else {
            PathKind::Link
        };
        let peer = admitted.peer.and_then(|i| self.peers.get(i));
        // A direct path that does not come up from here on ends its punch: no other path of it is taken.
        let lost = |e: NotLinked| {
            if let Some(session) = &direct {
                self.direct.path_lost(session, e.detail.clone());
            }
            e
        };
        let face_id = self.faces.alloc_face_id();
        let link = hs
            .admit(face_id, MESSAGE_DEADLINE, admission)
            .await
            .map_err(|e| lost(e.into()))?;
        admitted.end.bind(link.handle.clone());
        let reliability = self.reliable(&admitted, peer.as_deref());
        let link_service: Arc<dyn ndn_transport::LinkService> = if reliability {
            Arc::new(LpLinkService::with_reliability(
                ReliabilityConfig::ethernet(),
            ))
        } else {
            ndn_transport::default_link_service_for_kind(ndn_transport::FaceKind::Quic)
        };
        let transport: Arc<dyn ndn_transport::ErasedTransport> = Arc::new(link.face);
        // Test-only fault layer (feature `fault-injection`): the link's face meets the plan on arrival.
        #[cfg(feature = "fault-injection")]
        let transport = self.faults.wrap(
            transport,
            admitted.fingerprint,
            self.my_fingerprint(),
            direction,
        );
        let face = Face::from_parts(Arc::clone(&transport), Arc::clone(&link_service));
        let sender = Arc::new(Face::from_parts(transport, link_service));
        let handle = link.handle;
        match (&slot, &admitted.enrollment) {
            // Who shows no certificate may be joining by a code, while one is open.
            (Some(slot), Some(Enrollment::News(_, surface))) => {
                let joins = surface.clone().filter(|_| theirs.certificates.is_empty());
                slot.yields_while(move || !joins.as_ref().is_some_and(|s| s.0.open()));
            }
            // It keeps its place once its key has a request.
            (Some(slot), Some(Enrollment::Relay(of, None))) if only_asks_again => {
                let (codes, of) = (self.pairing_codes.lock().clone(), of.clone());
                slot.yields_while(move || {
                    let has = |c: &Arc<dyn crate::introduce::PairingCodes>| {
                        (of.iter()).any(|ns| !c.code_requests_for(ns, &peer_fp).is_empty())
                    };
                    !codes.as_ref().is_some_and(has)
                });
            }
            (Some(slot), _) => {
                let link = handle.clone();
                slot.yields_while(move || link.scope_unused());
            }
            (None, _) => {}
        }
        let peer_enrollment = link.peer_verdict.enrollment_link.unwrap_or_default();
        let mut enrolling = peer_enrollment.clone();
        if let Some(Enrollment::Device(ns) | Enrollment::News(ns, _)) = &admitted.enrollment
            && !enrolling.contains(ns)
        {
            enrolling.push(ns.clone());
        }
        if let Some(why) = told
            .as_deref()
            .and_then(|t| crate::relays::routes_too_few(t, theirs.channel_caps))
        {
            let relay = peer.as_ref().map_or("", |p| p.label.as_str());
            tracing::warn!(target: "face.quic", relay, %remote, key = %peer_fp, "{why}");
        }
        // The namespace route goes to a relay this device dials, whichever
        // side's dial this link came from (when both dial, one link stays);
        // a relay this device uses routes its namespaces and the ones it
        // follows at the relay's rank.
        let dials = admitted
            .peer
            .zip(peer.as_ref())
            .is_some_and(|(i, p)| self.has_path(i, p));
        let relay_routes = match (admitted.peer, &peer) {
            (Some(i), Some(p))
                if p.relay_use.is_some()
                    && kind == PathKind::Link
                    && !matches!(admitted.enrollment, Some(Enrollment::News(..))) =>
            {
                Some(RelayRoutes {
                    namespaces: self.judge().relay_routed_namespaces(p),
                    cost: self.relay_cost(i),
                })
            }
            _ => None,
        };
        // A relay entry with `routes` of its own routes those, whatever
        // this device follows.
        let relay = relay_routes
            .clone()
            .filter(|_| peer.as_ref().is_some_and(|p| p.routes.is_none()));
        let mut routes = routes_for(&self.peers, &admitted, dials, relay_routes);
        // A first contact that reached a relay of a namespace this device
        // follows routes that namespace whole, above every real path's cost:
        // its scope carries only the namespace's public key material
        // ([`Judge::first_contacts`](crate::admission::Judge)), and Nacks
        // every other Interest at once.
        if admitted.identities.is_empty()
            && admitted.enrollment.is_none()
            && let Some(ns) = admitted.peer.and_then(|id| {
                let contacts = self.first_contacts.lock();
                contacts.get(&id)?.relay_of.get().cloned()
            })
            && !routes.iter().any(|r| r.prefix == ns)
        {
            routes.push(crate::host::Route {
                prefix: ns,
                cost: crate::policy::JOINED_ROUTE_COST,
            });
        }
        // A full link to a key some entry grants also routes the sync group
        // of the owner of each space the key's entries grant, when the data
        // layer gives the space a group (the filter carries only that
        // group's names): whichever side dialled it, whatever admitted it.
        if admitted.enrollment.is_none() {
            let who = Who::of(admitted.fingerprint, &admitted.identities);
            let more = self.grant_routes(who, &routes);
            routes.extend(more);
        }
        // A person is told of a departure by a full link only: what a peer says
        // on an enrollment, introduction or departure link is not heard, and a
        // grant link tells the returning person of the marks it holds (an
        // entry that ended while they were away). Non-enrollment direct paths
        // get the joiner's routes too, without becoming `full` links.
        let routable_joined = enrolling.is_empty() && admitted.enrollment.is_none();
        let full = kind == PathKind::Link && routable_joined;
        let registration = Registration {
            fingerprint: admitted.fingerprint,
            peer: admitted.peer,
            identities: admitted.identities.clone(),
            terms,
            by_key,
            by_code: dialed.is_some_and(|id| {
                self.introduced.lock().contains_key(&id)
                    && !self.relinked.lock().contains(&id)
                    && !self.peers.get(id).is_some_and(|p| p.remembered)
            }),
            first_contact,
            devices: admitted.proved.clone(),
            grant: admitted.grant.clone(),
            ca: admitted.ca.clone(),
            shown,
            told,
            enrolling: enrolling.clone(),
            news: match &admitted.enrollment {
                Some(Enrollment::News(ns, _)) => Some(ns.clone()),
                _ => None,
            },
            stranger: match &admitted.enrollment {
                Some(Enrollment::Introduction(_)) => (theirs.certificates.first())
                    .and_then(decode_certificate)
                    .map(|cert| (*cert.name).clone()),
                _ => None,
            },
            path: LinkPath {
                face: face_id,
                handle: handle.clone(),
                direction,
                kind,
                gone: gone.clone(),
                since: Instant::now(),
                sender,
                routes: routes.clone(),
                relay,
                full,
                routable_joined,
                joined: Vec::new(),
            },
        };
        // What admitted the link was read before the verdicts, which the other device may hold back up to
        // MESSAGE_DEADLINE: the table asks it again as it takes the link.
        let registered = self.table.register(
            registration,
            self.my_fingerprint(),
            || self.ended_meanwhile(&admitted, by_key, dialed),
            || {
                self.faces.add_face(face, self.cancel.child_token());
                self.faces.add_routes(face_id, &routes);
            },
        );
        // The link is in the table: the next connection to this device may go on.
        drop(dial_turn);
        let generation = match registered {
            Ok(generation) => generation,
            Err(NotRegistered::Closed) => return Err(lost(handle.closed().await.into())),
            Err(NotRegistered::Refused(reason, why)) => {
                tracing::info!(target: "face.quic", key = %peer_fp, "closed a link that was coming up: {}", why.text);
                return Err(lost(NotLinked::refused_here(reason, why)));
            }
        };
        #[cfg(feature = "pairing")]
        if let Some((waits, namespace, offer)) = by_code.and_then(|half| half.waits) {
            // If whoever waited has gone, the link ends with what was to be told.
            let _ = waits.send(crate::hub::HubDialled {
                key: peer_fp,
                namespace,
                offer,
                link: handle.clone(),
            });
        }
        // The joiner's routes, after the face is in the forwarder: the routes
        // the set owes this path now are decided and given under the table's
        // lock, so a change of the set that came before or during the
        // registration is the one this path gets, and none is lost or given
        // to a face already gone.
        self.reroute_joined(None);
        // A served device of a namespace not held here: its Data crosses this
        // forwarder unvalidated while it is linked, and the namespace's group
        // (routed over the link above) runs with multicast meanwhile.
        let transit: Vec<Name> = admitted
            .identities
            .iter()
            .filter(|id| id.served.is_some())
            .map(|id| id.namespace.clone())
            .collect();
        for ns in &transit {
            self.faces.transit(ns, true);
        }
        // From here the path's face, routes and transit are taken away
        // whatever ends this: the link's end in the task below, or the
        // links stopping while this still runs or before that task starts.
        let mut teardown = Teardown {
            links: Arc::downgrade(self),
            face: face_id,
            transit: transit.clone(),
            fingerprint: admitted.fingerprint,
            generation,
            gone: gone.clone(),
            done: false,
        };
        tracing::info!(
            target: "face.quic",
            face = face_id.0,
            %remote,
            peer = %admitted.describe(),
            direction = ?direction,
            routes = ?routes.iter().map(|r| format!("{} cost {}", r.prefix, r.cost)).collect::<Vec<_>>(),
            "{} up",
            if direct.is_some() { "direct path" } else { "link" }
        );
        self.watch_up(&admitted, kind, direction, remote);
        if let Some(session) = direct {
            self.direct.path_up(&session, &handle);
        }
        self.explain_enrollment(&admitted, &peer_enrollment, face_id);
        self.departure_link_up(&admitted, &handle);
        if full {
            self.hear_departures(admitted.fingerprint, &handle);
            self.grant_link_up(&admitted, &handle);
        }
        if kind == PathKind::Link
            && enrolling.is_empty()
            && !matches!(admitted.enrollment, Some(Enrollment::Departure(_)))
        {
            self.link_up(&admitted, peer.as_deref(), face_id, &handle)
                .await;
            // Its entry's loop did not dial it, and keeps it from here as its mode says.
            if let Some(owner) = admitted.peer
                && dialed.is_some_and(|id| id != owner)
            {
                self.ctl(owner).poke();
            }
        }
        if matches!(admitted.enrollment, Some(Enrollment::News(..))) {
            let news = handle.clone();
            self.spawn(async move {
                tokio::select! {
                    _ = news.closed() => {}
                    () = tokio::time::sleep(NEWS_LIFE) => news.close(
                        CloseReason::Idle,
                        "a link for a trust context's news stays no longer; dial again",
                    ),
                }
            });
        }
        let weak = Arc::downgrade(self);
        let watched = handle.clone();
        let fingerprint = admitted.fingerprint;
        let describe = admitted.describe();
        let what = kind.as_str();
        // A link another device dialed here that carries no NDN packet for
        // `quiet_close`, while nothing routes to its face and it carries no
        // namespace in transit, is closed: its keep-alives would hold it
        // open for ever. A link this device dialed is its own mode's.
        let quiet = (kind == PathKind::Link && direction == ndn_face_quic::Direction::Accepted)
            .then_some(self.transport.quiet_close);
        self.spawn(async move {
            // `teardown` is this task's: dropped with it at the links'
            // cancel token, it takes the path away all the same.
            let why = if slot.is_none() && quiet.is_none() {
                watched.closed().await
            } else {
                let check = match quiet {
                    Some(quiet) if slot.is_none() => idle_check(quiet),
                    Some(quiet) => idle_check(quiet).min(ENROLLMENT_IDLE / 4),
                    None => ENROLLMENT_IDLE / 4,
                };
                let routed_side = |l: &Arc<Self>| l.faces.side_routes(face_id) > 0;
                let (mut carried, mut quiet_since) = (
                    activity(&watched, weak.upgrade().is_some_and(|l| routed_side(&l))),
                    Instant::now(),
                );
                // A link without a slot has no place to lose.
                let lost = slot.as_ref().map(|slot| slot.lost()).unwrap_or_default();
                let mut told = false;
                loop {
                    tokio::select! {
                        biased;
                        why = watched.closed() => break why,
                        () = lost.cancelled(), if !told => {
                            told = true;
                            watched.close(
                                CloseReason::Busy,
                                "another device needs this link's place here; dial again",
                            );
                            continue;
                        }
                        () = tokio::time::sleep(check) => {}
                    }
                    // An enrollment link that carries nothing for its idle
                    // lifetime is closed; the device dials again if it
                    // still needs it.
                    if slot.is_some()
                        && watched
                            .scope_idle_for()
                            .is_some_and(|idle| idle >= ENROLLMENT_IDLE)
                    {
                        watched.close(
                            CloseReason::Idle,
                            &format!(
                                "this enrollment link carried nothing for {} s and is closed; \
                                 your device dials again by itself while it enrolls",
                                ENROLLMENT_IDLE.as_secs()
                            ),
                        );
                        continue;
                    }
                    let Some(quiet) = quiet else { continue };
                    let routed = weak.upgrade().is_some_and(|l| routed_side(&l));
                    let now = activity(&watched, routed);
                    if now != carried {
                        (carried, quiet_since) = (now, Instant::now());
                    } else if quiet_since.elapsed() >= quiet
                        && transit.is_empty()
                        && !weak
                            .upgrade()
                            .is_some_and(|l| l.faces.routes_to(face_id) || routed_side(&l))
                    {
                        watched.close(
                            CloseReason::Idle,
                            &format!(
                                "this link carried no NDN packet and no channel frame that something \
                                 routes for {} s, and nothing on this device routes to it or carries a \
                                 namespace in transit over it: it is closed; your device dials again \
                                 when it has something to send or to serve",
                            quiet.as_secs()
                            ),
                        );
                    }
                }
            };
            drop(slot);
            drop(quota);
            tracing::info!(
                target: "face.quic",
                face = face_id.0,
                peer = %describe,
                path = what,
                "link down: {why}"
            );
            let ended = teardown.run();
            if let Some(links) = weak.upgrade()
                && let Some(ended) = ended
            {
                if ended.kind == PathKind::Direct && watched.datagrams() > 0 {
                    links.direct.carried(fingerprint);
                }
                links.maybe_asleep(fingerprint, &ended, watched.peer_reachability(), &why);
                if ended.last {
                    links.watch_down(
                        fingerprint,
                        ended.identities.first().map(|i| i.device.clone()),
                        ended.peer,
                        direction,
                        &why,
                    );
                }
                // Presence lists the devices of link paths: one ended, though the device's direct path may stay.
                if ended.last || ended.kind == PathKind::Link {
                    for id in &ended.identities {
                        links.announce_presence(&id.namespace);
                    }
                }
                if ended.peer.is_some_and(|p| links.peers.is_relay(p)) {
                    links.reselect_relays();
                }
            }
        });
        // A first contact is judged by its party's hello on every link made of
        // it too, not only on an adoption: a namespace held before the link
        // came up (or adopted while it came up) is judged all the same.
        if let Some(id) = dialed
            && self.first_contacts.lock().contains_key(&id)
        {
            let links = Arc::clone(self);
            self.spawn(async move {
                // The very device dialled, its link not identified: the
                // namespace was adopted while it came up. Made again as an
                // adoption makes it.
                if links.judge_first_contact(id).await {
                    links.relink_identified().await;
                }
            });
        }
        Ok(handle)
    }

    /// What ended since the link was `admitted` (`by_key`: by its key alone; dialled as peer `dialed`, when this device
    /// dialled it) that would have closed it had it been in the table: this device went offline, the host removed its
    /// peer or turned the device off, a certificate that admitted it, or one known of the key that alone did, was
    /// revoked, or its grant ended. Asked by the table as it takes the link
    /// ([`LinkTable::register`]), with the table locked.
    fn ended_meanwhile(
        &self,
        admitted: &Admitted,
        by_key: bool,
        dialed: Option<PeerId>,
    ) -> Option<(CloseReason, LinkDetail)> {
        if !self.is_online() {
            return Some((CloseReason::Shutdown, crate::online::offline_detail()));
        }
        if admitted.peer.is_some_and(|id| self.peers.get(id).is_none()) {
            let removed = LinkDetail::new(code::LINK_CLOSED_HERE, REMOVED);
            return Some((CloseReason::Released, removed));
        }
        if let Some(off) = self.link_off(&admitted.fingerprint, &admitted.proved, dialed) {
            return Some((CloseReason::Asleep, off));
        }
        if let Some(refusal) = self.judge().key_ended(
            &admitted.fingerprint,
            by_key,
            admitted.peer,
            &admitted.identities,
            dialed.is_some(),
        ) {
            return Some((refusal.reason, refusal.detail));
        }
        let keyring = self.trust.keyring();
        let revoked = |id: &Identity| id.revoked_by(&keyring.context_for(&id.device));
        if let Some((id, why)) = admitted
            .identities
            .iter()
            .find_map(|id| Some((id, revoked(id)?)))
        {
            // Another identity may admit the link still, with other routes and another scope than it was given: it is
            // made again, and judged by what holds now.
            let reason = if admitted.identities.iter().all(|id| revoked(id).is_some()) {
                CloseReason::Revoked
            } else {
                CloseReason::Enrolled
            };
            let detail = LinkDetail::new(code::KEY_REVOKED, closed_text(&why, None))
                .with("key", &id.certificates[0])
                .with("namespace", &id.namespace);
            return Some((reason, detail));
        }
        if let Some(why) = admitted
            .ca
            .iter()
            .find_map(|ca| ca.ended_by(&keyring.context_for(&ca.certificates[0])))
        {
            let detail = LinkDetail::new(code::LINK_CLOSED_HERE, closed_text(&why, None));
            return Some((CloseReason::Enrolled, detail));
        }
        let by = admitted.grant.as_ref()?;
        let who = Who::of(admitted.fingerprint, &admitted.identities);
        let now = self.rights(who).now();
        let ended = self.grants.ended_since(by, &admitted.identities, &now)?;
        Some((CloseReason::NotServed, ended))
    }

    /// A full link is up: the device is awake if it slept here, what waited
    /// for the link goes over it, this device tells it how to reach it
    /// while asleep, follows its presence list when it is a relay, and tells
    /// the members of each namespace the device was admitted in, linked
    /// here.
    async fn link_up(
        self: &Arc<Self>,
        admitted: &Admitted,
        peer: Option<&PeerSpec>,
        face: FaceId,
        handle: &LinkHandle,
    ) {
        self.awake(admitted.fingerprint).await;
        if let (Some(id), Some(peer)) = (admitted.peer, peer) {
            let ctl = self.ctl(id);
            ctl.dialled(None);
            self.flush_if_linked(&WaitFor::Peer(id)).await;
            ctl.clear_demand();
            let reach = self.reachability_for(id, peer);
            if reach.hold || reach.wake_token.is_some() {
                handle.send_reachability(&reach);
            }
            // Presence from a relay this device uses, or from any device
            // whose role one of its namespaces lets relay (a plain peer
            // entry for the namespace's relay).
            let relay_role = admitted.identities.iter().any(|i| {
                self.trust
                    .keyring()
                    .context_for(&i.device)
                    .link_policy()
                    .allows_relay(i.role.as_str())
            });
            if self.peers.is_relay(id) || relay_role {
                self.follow_presence(id, face, handle.clone());
            }
            if self.peers.is_relay(id) {
                self.reselect_relays();
            }
        }
        for id in &admitted.identities {
            self.announce_presence(&id.namespace);
        }
    }

    /// Say, once a link is up, what an enrollment link on either side
    /// carries and what makes it a full link.
    fn explain_enrollment(&self, admitted: &Admitted, peer_enrollment: &[Name], face: FaceId) {
        let judge = self.judge();
        let peer = judge.label(admitted);
        match &admitted.enrollment {
            Some(Enrollment::Relay(namespaces, introductions)) => tracing::info!(
                target: "face.quic",
                face = face.0,
                "admitted {peer} on an enrollment link: it carries only that device's enrollment \
                 in {} (Interests for its CA, trust context and certificates, and their answers){}; \
                 the device links as an enrolled device once it holds a certificate",
                list(namespaces),
                if introductions.is_some() {
                    " and the Interests of the introduction an open offer needs"
                } else {
                    ""
                }
            ),
            Some(Enrollment::OpenRelay(ns)) => tracing::info!(
                target: "face.quic",
                face = face.0,
                "admitted {peer} on a community-relay enrollment link for {ns}: it carries only \
                 enrollment, pairing hint, trust context, and certificate Interests for {ns} while \
                 a device of {ns} is linked here"
            ),
            Some(Enrollment::Device(ns)) => tracing::info!(
                target: "face.quic",
                face = face.0,
                "linked to {peer} for this device's enrollment in {ns} only: it holds no \
                 certificate in {ns}, so it cannot confirm the device there yet. Enroll it; \
                 the link is made again as a full link then"
            ),
            Some(Enrollment::News(ns, _)) => tracing::warn!(
                target: "face.quic",
                face = face.0,
                "linked to {peer} for the trust context of {ns} alone: its certificate doesn't hold \
                 in the version held here. If its device is to stay, pair it again"
            ),
            Some(Enrollment::Introduction(_)) => tracing::info!(
                target: "face.quic",
                face = face.0,
                "admitted {peer} on an introduction link: it carries only the Interests of the \
                 introduction an open offer needs and their answers; the device links fully \
                 once this device holds its namespace"
            ),
            Some(Enrollment::Departure(marks)) => tracing::info!(
                target: "face.quic",
                face = face.0,
                "admitted {peer} on a departure link: it was let go of {}, and the link carries \
                 only the members record that says so and the names that validate it, then \
                 closes",
                crate::admission::list(&marks.iter().map(|d| d.folder.clone()).collect::<Vec<_>>())
            ),
            None => {}
        }
        if peer_enrollment.is_empty() {
            return;
        }
        let enrolled: Vec<&Name> = peer_enrollment
            .iter()
            .filter(|ns| judge.own_role_in(ns).is_some())
            .collect();
        if enrolled.is_empty() {
            tracing::info!(
                target: "face.quic",
                face = face.0,
                "{peer} admitted this device on an enrollment link: it carries only this device's \
                 enrollment in {} until it enrolls; the link is made again as a full link then",
                list(peer_enrollment)
            );
        } else {
            tracing::warn!(
                target: "face.quic",
                face = face.0,
                "{peer} admitted this device only on an enrollment link, although it holds a \
                 certificate in {}: that device cannot validate it — it may hold an older version \
                 of the trust context (refresh it there) or lack the issuer chain. This device's key: {}",
                enrolled.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", "),
                admitted.fingerprint
            );
        }
    }

    /// One attempt over every path of `peer`; the first that links wins,
    /// else the last failure.
    async fn dial_once(
        self: &Arc<Self>,
        id: PeerId,
        peer: &PeerSpec,
    ) -> Result<LinkHandle, NotLinked> {
        if !self.is_online() {
            return Err(NotLinked::offline());
        }
        let mut last = NotLinked::from(LinkError::Connect(format!(
            "{} has no endpoint",
            peer.label
        )));
        for candidate in self.path_candidates(id, peer) {
            let addrs: Vec<SocketAddr> = match candidate {
                PathCandidate::Address(addr) => vec![addr],
                PathCandidate::Endpoint(endpoint) => {
                    match tokio::net::lookup_host(endpoint.as_str()).await {
                        Ok(addrs) => addrs.collect(),
                        Err(e) => {
                            last = LinkError::Connect(format!("cannot resolve {endpoint}: {e}"))
                                .into();
                            continue;
                        }
                    }
                }
            };
            for addr in addrs {
                let socket = match self.endpoint_for(addr) {
                    Ok(s) => s,
                    Err(e) => {
                        last = LinkError::Connect(format!("no socket to dial {addr} from: {e}"))
                            .into();
                        continue;
                    }
                };
                let attempt = async {
                    let hs = socket.connect(addr, peer.key).await?;
                    self.establish(hs, Origin::Dialed(id)).await
                };
                match attempt.await {
                    Ok(handle) => return Ok(handle),
                    // Another dial of this device reached the same device first: no other path
                    // of it is tried for a second link. Nor for a device turned off meanwhile.
                    Err(e) if link_exists(&e.detail) || refused_as_off(&e.error) => return Err(e),
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }

    /// The entry a dial made as `id`, which reached the device with key `key`, is made for: the host's for that device,
    /// when it wants its link, and a code or the memory dials it. What the hello says is said once, so such a dial says
    /// what the entry's own would: its link can then be the entry's, and nothing has to take its place while it is in
    /// use.
    fn dials_for(&self, id: PeerId, key: &KeyFingerprint) -> PeerId {
        if self.is_hosts(id) {
            return id;
        }
        // A record's name was proven with this key; a code's is what the code says.
        let dialled = self.peers.get(id);
        let named = dialled
            .as_ref()
            .filter(|p| p.remembered)
            .and_then(|p| p.device.as_ref());
        let named: Vec<&Name> = named.into_iter().collect();
        self.hosts_entry(key, &named)
            .filter(|owner| {
                let entry = self.peers.get(*owner);
                entry.is_some_and(|p| self.wants_link(*owner, &p, &self.ctl(*owner)))
            })
            .unwrap_or(id)
    }

    /// Whether peer `id`'s link is to be made now: it has a path, it is a
    /// chosen relay (when it is one), and its mode says so.
    pub(crate) fn wants_link(&self, id: PeerId, peer: &PeerSpec, ctl: &PeerCtl) -> bool {
        if peer.relay_use.is_some() && !self.relay_wanted(id) {
            return false;
        }
        match peer.mode {
            LinkMode::Always => true,
            LinkMode::Off => ctl.asked(),
            LinkMode::OnDemand { .. } => ctl.asked() || self.is_active() || ctl.demand(),
        }
    }

    /// Keep the link `handle` to peer `id` while it is wanted: closes it
    /// (as asleep, or released) once it is not — an on-demand link idle
    /// for its idle time while the host is not active, an off link the host
    /// no longer asks for, a relay no longer chosen, a removed peer.
    /// Returns once the link ended, with whether this device closed it.
    async fn keep(&self, id: PeerId, ctl: &PeerCtl, handle: &LinkHandle) -> bool {
        let mut seen = activity(handle, true);
        let mut quiet_since = Instant::now();
        loop {
            // Traffic is looked for every idle_check; once none came, sleep
            // to the idle deadline itself rather than to the next check.
            let check = match self.peers.get(id).map(|p| p.mode) {
                Some(LinkMode::OnDemand { idle }) => {
                    match idle.saturating_sub(quiet_since.elapsed()) {
                        left if left.is_zero() => idle_check(idle),
                        left => left.min(idle_check(idle)),
                    }
                }
                _ => Duration::from_secs(60),
            };
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return true,
                _ = handle.closed() => return false,
                () = ctl.changed() => {}
                () = tokio::time::sleep(check) => {}
            }
            let now = activity(handle, true);
            if now != seen {
                seen = now;
                quiet_since = Instant::now();
            }
            let Some(peer) = self.peers.get(id) else {
                release(handle, false, REMOVED);
                return true;
            };
            if peer.relay_use.is_some() && !self.relay_wanted(id) {
                let text = "this device links to a more preferred relay now; it uses this one again if that \
                            one is lost";
                tracing::info!(target: "face.quic", peer = %peer.label, "releasing relay {}: {text}", peer.label);
                release(handle, false, text);
                return true;
            }
            match peer.mode {
                LinkMode::Off if !ctl.asked() => {
                    release(handle, true, TURNED_OFF);
                    return true;
                }
                LinkMode::OnDemand { idle }
                    if !ctl.asked() && !self.is_active() && quiet_since.elapsed() >= idle =>
                {
                    let text = format!(
                        "this device's on-demand link carried nothing for {} s and sleeps; it links again \
                         when it has traffic",
                        idle.as_secs()
                    );
                    tracing::info!(target: "face.quic", peer = %peer.label, "closing the link to {}: {text}", peer.label);
                    release(handle, true, &text);
                    return true;
                }
                _ => {}
            }
        }
    }
}

async fn accept_loop(links: Weak<Links>, listener: Arc<LinkEndpoint>) {
    let host = Weak::clone(&links);
    listener.let_in_while(move || {
        host.upgrade()
            .is_some_and(|links| links.introduction_surface().is_some())
    });
    loop {
        let Some(cancel) = links.upgrade().map(|l| l.cancel.clone()) else {
            return;
        };
        let incoming = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            incoming = listener.accept() => incoming,
        };
        let Some(incoming) = incoming else { return };
        let Some(links) = links.upgrade() else { return };
        let tasks = links.tasks.clone();
        tasks.spawn(inbound(links, incoming));
    }
}

async fn inbound(links: Arc<Links>, incoming: Incoming) {
    let remote = incoming.remote_address();
    let hs = match incoming.handshake().await {
        Ok(hs) => hs,
        Err(e) => {
            tracing::info!(target: "face.quic", %remote, "inbound link handshake failed: {e}");
            return;
        }
    };
    // A refusal here was logged with its reason where it was decided.
    if let Err(e) = links.establish(hs, Origin::Accepted).await
        && !matches!(e.error, LinkError::RefusedHere { .. })
    {
        tracing::info!(target: "face.quic", %remote, "inbound link did not come up: {}", e.error);
    }
}

/// A punch session as logs and refusals show it.
fn hex(session: &PathSession) -> String {
    session.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether a dial failed because this device refused the connection for another that
/// reaches the same device (the cause the detail of such a refusal carries).
pub(crate) fn link_exists(detail: &LinkDetail) -> bool {
    detail.code == code::LINK_EXISTS || detail.causes.iter().any(|c| c.code == code::LINK_EXISTS)
}

/// Whether this device refused the link because it is off here.
fn refused_as_off(error: &LinkError) -> bool {
    matches!(
        error,
        LinkError::RefusedHere {
            reason: CloseReason::Asleep,
            ..
        }
    )
}

/// The close reason `reason` as details carry it: its code (§6.1), hex.
pub(crate) fn close_code(reason: CloseReason) -> String {
    format!("0x{:02x}", reason.code())
}

/// What a link error says, as a detail (its sentence is the error's).
pub(crate) fn link_error_detail(error: &LinkError) -> LinkDetail {
    let text = error.to_string();
    match error {
        LinkError::NoLinkKey(e) => LinkDetail::new(code::LINK_NO_KEY, text).with("error", e),
        LinkError::Tls(e) => LinkDetail::new(code::LINK_TLS, text).with("error", e),
        LinkError::Connect(e) => LinkDetail::new(code::LINK_CONNECT, text).with("error", e),
        LinkError::UnexpectedKey {
            expected,
            presented,
        } => LinkDetail::new(code::LINK_UNEXPECTED_KEY, text)
            .with("expected", expected)
            .with("presented", presented),
        LinkError::Refused {
            reason,
            text: theirs,
        } => {
            let detail = LinkDetail::new(code::LINK_CLOSED_BY_PEER, text).with("text", theirs);
            match reason {
                Some(r) => detail.with("reason", close_code(*r)),
                None => detail,
            }
        }
        LinkError::RefusedHere { reason, text: ours } => {
            LinkDetail::new(code::LINK_CLOSED_HERE, text)
                .with("reason", close_code(*reason))
                .with("text", ours)
        }
        LinkError::Protocol(e) => LinkDetail::new(code::LINK_PROTOCOL, text).with("error", e),
        LinkError::Timeout => LinkDetail::new(code::LINK_TIMEOUT, text),
        LinkError::Io(e) => LinkDetail::new(code::LINK_IO, text).with("error", e),
    }
}

/// A link that did not come up: the error, and what it says as a detail —
/// for a link this device refused, with the refusal as its cause.
#[derive(Debug)]
pub(crate) struct NotLinked {
    pub(crate) error: LinkError,
    pub(crate) detail: LinkDetail,
}

impl NotLinked {
    /// No attempt was made: this device is offline.
    pub(crate) fn offline() -> Self {
        Self {
            error: LinkError::Connect(crate::online::WENT_OFFLINE.into()),
            detail: crate::online::offline_detail(),
        }
    }

    /// This device refused the link with `reason`, saying `why` (already
    /// told to the other device).
    pub(crate) fn refused_here(reason: CloseReason, why: LinkDetail) -> Self {
        let error = LinkError::RefusedHere {
            reason,
            text: why.text.clone(),
        };
        let detail = LinkDetail::new(code::LINK_CLOSED_HERE, error.to_string())
            .with("reason", close_code(reason))
            .caused_by(why);
        Self { error, detail }
    }
}

impl From<LinkError> for NotLinked {
    fn from(error: LinkError) -> Self {
        Self {
            detail: link_error_detail(&error),
            error,
        }
    }
}

/// Keep peer `id` linked as its mode and the relay choice say: dial its
/// paths in order when its link is wanted, again with backoff whenever it
/// drops (once, for a peer that is not persistent and links always), and
/// close it when it is no longer wanted. Ends when the peer is removed.
pub(crate) async fn dial_loop(links: Weak<Links>, id: PeerId, ctl: Arc<PeerCtl>) {
    let mut backoff = Backoff::default();
    // The link of a dial of the same device made at the same time that this peer's dial gave
    // way to: it is this peer's link as well (the next turn of the loop keeps it).
    let mut sibling: Option<LinkHandle> = None;
    // Nothing was dialled for this entry yet: a link its device has is older than the entry.
    let mut new = true;
    loop {
        let Some(this) = links.upgrade() else { return };
        let cancel = this.cancel.clone();
        let Some(peer) = this.peers.get(id) else {
            if let Some(handle) = this.table.link_to(id) {
                release(&handle, false, REMOVED);
            }
            this.watch_next(id, Next::Gone);
            return;
        };
        let one_shot = !peer.persistent && peer.mode == LinkMode::Always;

        // Offline: no link, no attempt; the loop waits for the device to be
        // online again and then dials at once.
        if !this.is_online() {
            this.watch_next(id, Next::WhenOnline);
            let online = this.online.subscribe();
            drop(this);
            if !crate::online::wait_online(online, &cancel).await {
                return;
            }
            backoff.reset();
            ctl.take_kick();
            continue;
        }

        // Linked (dialled, or the other device dialled this one): keep it
        // while it is wanted.
        let adopted = sibling.take().map(|handle| (handle, None));
        let path = this.table.link_path(id);
        if let Some((handle, gone)) = path.map(|(h, gone)| (h, Some(gone))).or(adopted) {
            backoff.reset();
            // Its mode turned off closed it, here or where the mode was set: not a drop. Nor is it when it was another's
            // link, closed below to be made again as this entry's.
            let anothers = gone.is_none();
            let closed_here = this.keep(id, &ctl, &handle).await
                || match handle.closed().await {
                    LinkError::RefusedHere { reason, .. } => {
                        reason == CloseReason::Asleep
                            || (anothers && reason == CloseReason::Enrolled)
                    }
                    _ => false,
                };
            // A relay that closed its link saying it shuts down is not
            // there to redial: it counts as failed now, so the next relay
            // stands in at once while this one is dialled again with
            // backoff.
            if !closed_here
                && peer.relay_use.is_some()
                && let LinkError::Refused {
                    reason: Some(CloseReason::Shutdown),
                    ..
                } = handle.closed().await
            {
                ctl.dialled(Some(LinkDetail::new(
                    code::PEER_SHUTTING_DOWN,
                    "it closed its link: it is shutting down",
                )));
                this.reselect_relays();
            }
            let wanted = this.wants_link(id, &peer, &ctl);
            let codes = !this.is_hosts(id);
            let offline = !this.is_online();
            drop(this);
            if cancel.is_cancelled() {
                return;
            }
            if offline {
                // Closed for going offline: the top of the loop waits.
                continue;
            }
            // A code's entry is over with its link, unless the link was closed to be made again.
            let again = relink_once(&links, id);
            if (!closed_here || codes) && !again && one_shot {
                decided(&links, id, Next::Gone);
                return;
            }
            decided(
                &links,
                id,
                match (wanted, closed_here) {
                    (false, _) => Next::WhenWanted,
                    (true, false) => Next::Redialling {
                        within: backoff.after_drop(),
                    },
                    (true, true) => Next::Redialling {
                        within: Duration::ZERO,
                    },
                },
            );
            if closed_here {
                // Until it has left the table it would be found there again, closed.
                if let Some(gone) = gone {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        () = gone.cancelled() => {}
                    }
                }
            } else {
                // Dropped: dial again after the first backoff (the other
                // device may be restarting).
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(backoff.after_drop()) => {}
                }
            }
            continue;
        }

        if !this.wants_link(id, &peer, &ctl) {
            drop(this);
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = ctl.changed() => {}
            }
            continue;
        }

        let relink = format!(
            "this device added the device of this link as its peer {}; it links again as that peer's link",
            peer.label
        );
        // A link the device made before the host added this entry is not the entry's, and has to be made again. Now, as
        // it is added: the device may keep refusing this entry's dial for its own link, and what the host does next goes
        // over the link.
        if std::mem::take(&mut new)
            && this.is_hosts(id)
            && let Some(key) = peer.key
            && let Some(older) = this.table.relink_unowned(&key, id, |_| false, &relink)
        {
            sibling = Some(older);
            continue;
        }

        let turn = if ctl.take_staggered() {
            this.dial_turn().await
        } else {
            None
        };
        let attempt = this.dial_once(id, &peer).await;
        drop(turn);
        if let Err(e) = &attempt
            && link_exists(&e.detail)
            && let Some(key) = peer.key
            && let Some(handle) = this.table.link_to_key(&key)
        {
            // A code's entry dialled a device that is linked meanwhile: that link is not its own to keep.
            if one_shot && !this.is_hosts(id) {
                return;
            }
            // A link no peer entry named when it came up (accepted before
            // the host added this peer) was judged, told and routed as a
            // stranger's: it is made again, now as this peer's. Not for a
            // remembered peer: a link it dials in is judged as no entry's by
            // design, so made again it would be unowned again, and the two
            // redials would close each other's links round after round.
            if !peer.remembered {
                let memorys = |id| this.peers.get(id).is_some_and(|p| p.remembered);
                this.table.relink_unowned(&key, id, memorys, &relink);
            }
            sibling = Some(handle);
            ctl.dialled(None);
            continue;
        }
        let wait = match attempt {
            Ok(_) => {
                ctl.dialled(None);
                // A code's, which made the link of the host's entry for the device: that entry keeps it.
                if one_shot
                    && !this.is_hosts(id)
                    && this.table.link_to(id).is_none()
                    && peer.key.is_some_and(|key| this.table.is_linked(&key))
                {
                    return;
                }
                continue;
            }
            Err(e) => {
                // Offline or removed meanwhile: the top of the loop waits, or ends.
                let Some(now) = this.peers.get(id).filter(|_| this.is_online()) else {
                    continue;
                };
                // An entry dialled once is over when that dial fails, but not when it was turned off meanwhile, nor
                // when what refused it is that the device was, or that the link is to be made again.
                let again = refused_as_off(&e.error)
                    || matches!(
                        e.error,
                        LinkError::RefusedHere {
                            reason: CloseReason::Enrolled,
                            ..
                        }
                    );
                let over =
                    one_shot && now.mode == LinkMode::Always && !(again && this.is_hosts(id));
                let refused = !e.error.is_transient();
                let wait = backoff.after_failure(refused);
                tracing::warn!(
                    target: "face.quic",
                    peer = %peer.label,
                    retry_in_secs = wait.as_secs_f32(),
                    "link to {} failed: {}",
                    peer.label,
                    e.error
                );
                this.watch_failed(
                    id,
                    peer.key,
                    &e.detail,
                    if over {
                        Next::Gone
                    } else {
                        Next::Redialling { within: wait }
                    },
                );
                let retry = format!("{:.1}", wait.as_secs_f32());
                ctl.dialled(Some(
                    LinkDetail::new(
                        code::DIAL_FAILED,
                        format!(
                            "its last dial failed: {}; retried after {retry} s",
                            e.detail.text
                        ),
                    )
                    .with("retry_secs", retry)
                    .caused_by(e.detail),
                ));
                if peer.relay_use.is_some() {
                    this.reselect_relays();
                }
                // What waits for an on-demand link that cannot be made is
                // answered now rather than at its lifetime's end.
                if matches!(peer.mode, LinkMode::OnDemand { .. }) && ctl.demand() {
                    ctl.clear_demand();
                    this.waiting()
                        .drop_all(&WaitFor::Peer(id), ndn_packet::nack::NackReason::NoRoute)
                        .await;
                }
                if over {
                    return;
                }
                wait
            }
        };
        drop(this);
        let until = tokio::time::Instant::now() + wait;
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = tokio::time::sleep_until(until) => break,
                () = ctl.changed() => if ctl.take_kick() { break },
            }
        }
    }
}

/// Whether `peer` is to be dialled again once, its enrollment link having
/// been closed because this device enrolled.
fn relink_once(links: &Weak<Links>, id: PeerId) -> bool {
    links.upgrade().is_some_and(|l| l.table.take_relink(id))
}

/// Tell the link status what peer `id`'s loop does next.
fn decided(links: &Weak<Links>, id: PeerId, next: Next) {
    if let Some(links) = links.upgrade() {
        links.watch_next(id, next);
    }
}

#[cfg(test)]
#[path = "links_shutdown_tests.rs"]
mod shutdown_tests;

/// [`Links::shutdown`] was called from a task of these links: it would wait
/// for itself and never return, so nothing was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownRefused;

impl std::fmt::Display for ShutdownRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Links::shutdown was called from a task of these links (a callback or observer \
             they run): it would wait for itself, so nothing was stopped; call it from a task \
             of the host's own, outside the links",
        )
    }
}

impl std::error::Error for ShutdownRefused {}

/// What an established path put in the forwarder, taken away once: by its
/// task when the link ends ([`Teardown::run`]), or when it is dropped (the
/// links stopped while the path came up or ran, its task dropped at their
/// token), so no face, route or transit of a link outlives the links.
struct Teardown {
    links: Weak<Links>,
    face: FaceId,
    transit: Vec<Name>,
    fingerprint: KeyFingerprint,
    generation: u64,
    /// Cancelled once the face and routes are gone.
    gone: CancellationToken,
    done: bool,
}

impl Teardown {
    /// End the path's transit, take it out of the table and remove its face
    /// (with its routes); what ended, if the path was still in the table.
    /// Once: a second call, and the drop after it, do nothing.
    fn run(&mut self) -> Option<crate::table::Ended> {
        if std::mem::replace(&mut self.done, true) {
            return None;
        }
        let ended = self.links.upgrade().and_then(|links| {
            for ns in &self.transit {
                links.faces.transit(ns, false);
            }
            let ended = links.table.unregister(self.fingerprint, self.generation);
            links.faces.remove_face(self.face);
            ended
        });
        self.gone.cancel();
        ended
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        let _ = self.run();
    }
}
