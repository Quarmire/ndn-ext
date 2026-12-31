//! The live links: one per device pair, each with its paths (the link
//! dialled or accepted, and a direct path a punch made), which one stays
//! when both dial, links to make again after an enrollment or a change of
//! this device's memberships, and the links (or the memberships of links) a
//! revocation ends.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Instant, SystemTime};

use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

use ndn_face_quic::{CloseReason, Direction, KeyFingerprint, LinkHandle, SideStats};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
use ndn_security::SignedTrustContext;
use ndn_transport::{Face, FaceId};

use crate::admission::{CaHolding, Identity, RENEW, Refusal};
use crate::grants::Grant;
use crate::host::Route;
use crate::joined::JoinedSet;
use crate::peer::PeerId;
use crate::policy::DIAL_RACE_WINDOW;
use crate::rights::Who;
use crate::routes::RelayRoutes;
use crate::serving::Terms;
use crate::status::{PathKind, PathStatus};

/// Which link stays when a link to a device that is already linked comes
/// up: each side dialled the other (the directions differ), and both keep
/// the link dialled by the device with the smaller key fingerprint. In any
/// other case the newer link replaces the older one (the other device
/// dialled again, having lost the older one). `mine` is `None` when this
/// device has no usable key: the newer link wins.
pub fn keeps_existing(
    existing: Direction,
    new: Direction,
    mine: Option<KeyFingerprint>,
    theirs: KeyFingerprint,
) -> bool {
    existing != new
        && mine.is_some_and(|mine| {
            let keep_mine = mine < theirs;
            (existing == Direction::Dialed) == keep_mine
        })
}

/// One way a link reaches its device: a QUIC connection and its face.
pub(crate) struct LinkPath {
    pub(crate) face: FaceId,
    pub(crate) handle: LinkHandle,
    pub(crate) direction: Direction,
    /// [`PathKind::Link`] or [`PathKind::Direct`].
    pub(crate) kind: PathKind,
    /// Cancelled once the path's face and routes are gone.
    pub(crate) gone: CancellationToken,
    pub(crate) since: Instant,
    /// Sends over the path's face directly, past the forwarder: Interests
    /// that waited for this link (on demand, or held while the device
    /// slept) go out this way.
    pub(crate) sender: Arc<Face>,
    /// The routes the path's face got.
    pub(crate) routes: Vec<Route>,
    /// On a link path to a relay this device uses (with no `routes` of its
    /// own): the namespaces it routes as the relay's and their cost, kept
    /// current by [`LinkTable::reroute_relays`].
    pub(crate) relay: Option<RelayRoutes>,
    /// A full link: a path of kind [`PathKind::Link`] that is no enrollment,
    /// introduction or departure link.
    pub(crate) full: bool,
    /// A non-enrollment path (link or direct path): neither side admitted it
    /// as an enrollment, introduction, news or departure link. Only such a
    /// path gets the joiner's routes ([`LinkTable::reroute_joined`]).
    pub(crate) routable_joined: bool,
    /// The prefixes of the joiner's routes ([`LinkTable::reroute_joined`])
    /// this path's face got, and no other route of it is among them.
    pub(crate) joined: Vec<Name>,
}

/// What a link path's face gains and loses when the namespaces it routes
/// over a relay change ([`LinkTable::reroute_relays`]).
pub(crate) struct Rerouted {
    pub(crate) face: FaceId,
    pub(crate) added: Vec<Route>,
    pub(crate) removed: Vec<Name>,
}

/// A path that ended, as [`LinkTable::unregister`] reports it.
pub(crate) struct Ended {
    pub(crate) peer: Option<PeerId>,
    /// The identities the link was admitted by (still), the deciding one
    /// first.
    pub(crate) identities: Vec<Identity>,
    /// [`Registration::devices`].
    pub(crate) devices: Vec<Name>,
    pub(crate) kind: PathKind,
    pub(crate) routes: Vec<Route>,
    /// It was an enrollment link.
    pub(crate) enrolling: bool,
    /// No path of the link is left: the device is not linked any more.
    pub(crate) last: bool,
}

/// A device linked over a full link, for presence: its identity in the
/// namespace asked for.
pub(crate) struct Member {
    pub(crate) fingerprint: KeyFingerprint,
    pub(crate) identity: Identity,
    pub(crate) handle: LinkHandle,
}

/// A membership a revocation took from a path another membership still
/// admits: the path's face with the routes it loses (the forwarder's side
/// routes over it were installed under channel authority it no longer has),
/// and a link path's handle, to tell the device it is no longer listed in that
/// namespace.
pub(crate) struct Dropped {
    pub(crate) namespace: Name,
    pub(crate) routes: (FaceId, Vec<Name>),
    pub(crate) handle: Option<LinkHandle>,
}

/// A direct path up now, as [`LinkTable::direct_paths`] lists it.
pub(crate) struct DirectUp {
    pub(crate) fingerprint: KeyFingerprint,
    pub(crate) peer: Option<PeerId>,
    pub(crate) device: Option<Name>,
    pub(crate) handle: LinkHandle,
    /// Cancelled once the path's face and routes are gone.
    pub(crate) gone: CancellationToken,
}

/// A path as the table keeps it, with what admitted it: the device chooses
/// what each hello shows, so what admits one path says nothing of another.
struct LivePath {
    path: LinkPath,
    generation: u64,
    /// The peer entry it was admitted as: the entry's end closes it.
    peer: Option<PeerId>,
    /// The identities it was admitted by, the deciding one first.
    identities: Vec<Identity>,
    /// [`Registration::terms`].
    terms: Vec<Terms>,
    /// [`Registration::by_key`].
    by_key: bool,
    /// [`Registration::by_code`].
    by_code: bool,
    /// [`Registration::first_contact`].
    first_contact: bool,
    /// The CA endpoints it routes toward the peer, by the CA key the peer
    /// proved: a revocation of their certificates ends those routes.
    ca: Vec<CaHolding>,
    /// The grant that admitted it, when no policy did: its end closes the
    /// path.
    grant: Option<Grant>,
}

/// A link to one device, by its key.
struct LiveLink {
    /// [`Registration::devices`], of each of its paths.
    devices: Vec<Name>,
    /// The namespaces this device showed in its hello on the link path
    /// (its link key's and its memberships'): when they change, the link
    /// is made again.
    shown: Vec<Name>,
    /// The space groups this device told the peer it follows in its hello,
    /// when the peer is a relay it uses (sorted): when the groups it would
    /// tell now differ, the link is made again to tell them. `None`: the
    /// hello told nothing.
    told: Option<Vec<Name>>,
    /// The namespaces this link is an enrollment link for, on either side,
    /// for this device's enrollment: once this device enrolls in one, the
    /// link is made again as a full link.
    enrolling: Vec<Name>,
    /// The namespace whose news alone the link carries
    /// ([`Enrollment::News`](crate::admission::Enrollment)).
    news: Option<Name>,
    /// On an introduction link, the certificate its peer showed, which nobody held here vouches for.
    stranger: Option<Name>,
    /// Its paths: at most one of each kind (the one-link rule applies per
    /// kind).
    paths: Vec<LivePath>,
}

impl LivePath {
    /// Take the CA endpoints that `ended` from the path with their routes;
    /// the prefixes it routes no longer.
    fn end_ca(&mut self, ended: impl Fn(&CaHolding) -> bool) -> Vec<Name> {
        let gone: Vec<CaHolding> = self.ca.extract_if(.., |holding| ended(holding)).collect();
        let routes = &mut self.path.routes;
        let mut lost: Vec<Name> = routes
            .extract_if(.., |r| {
                let of = |c: &CaHolding| crate::routes::is_ca_holder_route(&c.endpoint, r);
                gone.iter().any(of)
            })
            .map(|r| r.prefix)
            .collect();
        // A prefix another route of the path still has stays routed.
        lost.retain(|prefix| !routes.iter().any(|r| r.prefix == *prefix));
        lost
    }
}

impl LiveLink {
    /// Its path of kind [`PathKind::Link`].
    fn link(&self) -> Option<&LivePath> {
        self.paths.iter().find(|p| p.path.kind == PathKind::Link)
    }

    /// The path the link is shown by: its link path, else its direct one.
    fn shown_by(&self) -> Option<&LivePath> {
        self.link().or(self.paths.first())
    }
}

/// Why [`LinkTable::register`] recorded no path.
pub(crate) enum NotRegistered {
    /// Its connection was closed already.
    Closed,
    /// It was closed here, for this reason and in these words.
    Refused(CloseReason, LinkDetail),
}

/// A full link to a device of a person, as [`LinkTable::persons_links`] lists it.
#[cfg(feature = "collections")]
pub(crate) struct PersonsLink {
    pub(crate) who: Who,
    /// The grant that admitted it, when no policy did.
    pub(crate) grant: Option<Grant>,
    pub(crate) peer: Option<PeerId>,
    pub(crate) handle: LinkHandle,
}

/// What [`LinkTable::register`] records about an admitted link.
pub(crate) struct Registration {
    pub(crate) fingerprint: KeyFingerprint,
    pub(crate) peer: Option<PeerId>,
    pub(crate) identities: Vec<Identity>,
    /// What the link would be under if each of `identities` decided it, in their order.
    pub(crate) terms: Vec<Terms>,
    /// Nothing but its key holds the link up ([`Judge::rests_on_key`](crate::admission::Judge::rests_on_key)).
    pub(crate) by_key: bool,
    /// A code's dial made it, and it was not made again since.
    pub(crate) by_code: bool,
    /// Who dialled it showed no certificate over it, as a code's first contact does. Both
    /// devices know it of a link, the one from the hello it sent, the other from the one it got.
    pub(crate) first_contact: bool,
    /// The devices it proved to be in namespaces held here, whether or not they admitted the link: what the host's word
    /// on a device is looked up by.
    pub(crate) devices: Vec<Name>,
    /// The namespaces this device showed in its hello (sorted).
    pub(crate) shown: Vec<Name>,
    /// The space groups this device told the peer it follows (`None`: none
    /// was told, the peer is no relay this device uses).
    pub(crate) told: Option<Vec<Name>>,
    pub(crate) enrolling: Vec<Name>,
    /// The namespace whose news alone it carries.
    pub(crate) news: Option<Name>,
    /// On an introduction link, the certificate its peer showed.
    pub(crate) stranger: Option<Name>,
    pub(crate) path: LinkPath,
    /// The grant that admitted the link, when no policy did.
    pub(crate) grant: Option<Grant>,
    /// The CA endpoints the link routes toward the peer, by the CA key it
    /// proved ([`CaHolding`]).
    pub(crate) ca: Vec<CaHolding>,
}

/// A live link as [`LinkTable::views`] reports it.
pub(crate) struct LinkView {
    pub(crate) fingerprint: KeyFingerprint,
    pub(crate) peer: Option<PeerId>,
    pub(crate) device: Option<Name>,
    /// The grant that admitted the link, when one did.
    pub(crate) granted: Option<Grant>,
    pub(crate) paths: Vec<PathStatus>,
    /// What the paths' side paths carried, together.
    pub(crate) side: SideStats,
}

/// Which of the links this device accepted an address change lost.
#[derive(Clone, Copy)]
pub(crate) enum Gone<'a> {
    /// Every one: the host says the network changed, and not what changed.
    Every,
    /// Those accepted at one of these addresses of this device.
    At(&'a BTreeSet<IpAddr>),
}

#[derive(Default)]
pub(crate) struct LinkTable {
    live: Mutex<HashMap<KeyFingerprint, LiveLink>>,
    generation: AtomicU64,
    /// Peers to dial again once (even when not persistent): their
    /// enrollment link was closed because this device enrolled.
    relink: Mutex<HashSet<PeerId>>,
    /// The joiner's routes ([`Links::set_joined_routes`](crate::Links::set_joined_routes)),
    /// read under `live` by every registration and reroute, so what a path
    /// is given is always of the newest set.
    joined: Mutex<JoinedSet>,
    /// Notified when a link is admitted: its certificates may lapse before the
    /// ones the task that ends lapsed links sleeps for.
    lapse_wake: Arc<tokio::sync::Notify>,
}

pub(crate) const ALREADY_LINKED: &str = "a link between these two devices already exists";
const ALREADY_DIRECT: &str = "a newer direct path between these two devices took this one's place";

/// The turn to establish a dialled link to one device: a device dials another's key one
/// connection at a time through the registration of its link.
///
/// Two connections of the same dialler to the same device that come up together are, to each
/// end, "the newer replaces the older" ([`register`](LinkTable::register)), and the two ends
/// see them register in orders of their own: when the orders differ each end closes the
/// connection the other keeps and the device pair is left with no link. The dialler is the
/// one end that can choose, so it does not run two at once: the second waits for the first's
/// link to be registered (its hello is not sent before) and, finding it there, stays out of
/// its way ([`Links::establish`](crate::Links)).
#[derive(Default)]
pub(crate) struct DialTurns(Mutex<HashMap<KeyFingerprint, Weak<tokio::sync::Mutex<()>>>>);

/// The turn of one connection to a device, given back when dropped.
pub(crate) struct DialTurn {
    _held: tokio::sync::OwnedMutexGuard<()>,
}

impl DialTurns {
    /// Wait for the turn to establish a link to `key`; whether another connection to it held
    /// the turn first.
    pub(crate) async fn take(&self, key: KeyFingerprint) -> (DialTurn, bool) {
        let turn = {
            let mut turns = self.0.lock();
            turns.retain(|_, turn| turn.strong_count() > 0);
            match turns.get(&key).and_then(Weak::upgrade) {
                Some(turn) => turn,
                None => {
                    let turn = Arc::new(tokio::sync::Mutex::new(()));
                    turns.insert(key, Arc::downgrade(&turn));
                    turn
                }
            }
        };
        match Arc::clone(&turn).try_lock_owned() {
            Ok(held) => (DialTurn { _held: held }, false),
            Err(_) => (
                DialTurn {
                    _held: turn.lock_owned().await,
                },
                true,
            ),
        }
    }
}

impl LinkTable {
    /// Record an admitted path, give it to the forwarder (`up`) and return its
    /// generation; when none is to be recorded, the path is closed: `ended`
    /// says what admitted it holds no longer, or the path of its kind already
    /// in place stays. A path of another kind joins the link: a direct path is
    /// a second path of the link to that device, not a link of its own.
    ///
    /// `ended` is asked with the table locked. Whatever ends links (a mode, a
    /// revocation, a grant, a removed peer, offline) changes first and closes
    /// the links of the table after, under the same lock
    /// ([`close_off`](Self::close_off), [`close_revoked`](Self::close_revoked),
    /// [`close_granted`](Self::close_granted), [`close_peer`](Self::close_peer),
    /// [`close_all`](Self::close_all)): whichever comes second sees what the
    /// first did, so no path is recorded, nor its face given, once such a
    /// change returned. Neither may call back into the table.
    pub(crate) fn register(
        &self,
        link: Registration,
        mine: Option<KeyFingerprint>,
        ended: impl FnOnce() -> Option<(CloseReason, LinkDetail)>,
        up: impl FnOnce(),
    ) -> Result<u64, NotRegistered> {
        let generation = self.register_path(link, mine, ended, up);
        self.lapse_wake.notify_one();
        generation
    }

    fn register_path(
        &self,
        link: Registration,
        mine: Option<KeyFingerprint>,
        ended: impl FnOnce() -> Option<(CloseReason, LinkDetail)>,
        up: impl FnOnce(),
    ) -> Result<u64, NotRegistered> {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let kind = link.path.kind;
        let text = match kind {
            PathKind::Direct => ALREADY_DIRECT,
            _ => ALREADY_LINKED,
        };
        let mut live = self.live.lock();
        if link.path.handle.is_closed() {
            return Err(NotRegistered::Closed);
        }
        if let Some((reason, why)) = ended() {
            link.path.handle.close(reason, &why.text);
            return Err(NotRegistered::Refused(reason, why));
        }
        let new = LivePath {
            path: link.path,
            generation,
            peer: link.peer,
            identities: link.identities,
            terms: link.terms,
            by_key: link.by_key,
            by_code: link.by_code,
            first_contact: link.first_contact,
            ca: link.ca,
            grant: link.grant,
        };
        let Some(existing) = live.get_mut(&link.fingerprint) else {
            live.insert(
                link.fingerprint,
                LiveLink {
                    devices: link.devices,
                    shown: link.shown,
                    told: link.told,
                    enrolling: link.enrolling,
                    news: link.news,
                    stranger: link.stranger,
                    paths: vec![new],
                },
            );
            up();
            return Ok(generation);
        };
        // Only a link registered within `DIAL_RACE_WINDOW` can be the other
        // half of a simultaneous dial; an older one that the same device
        // dials past has been lost on its side (it moved, §17D.3), and the
        // newer link, proven by the same key, replaces it. A closed one is on
        // its way out of the table, and stays for nobody. One for a
        // namespace's news gives way to any that carries more.
        //
        // None of that when one of the two is a first contact and the other
        // side dialled the other: it stays, at any age and whatever it
        // carries. A join asks over it, and the device that made it takes no
        // link of the other's for it. By the rule above, the inviter's
        // memory dialling a joiner it still knows took the link away from
        // one side and was refused by the other, and neither was left.
        let gives_way = existing.news.is_some() && link.news.is_none();
        let stays = |p: &LivePath| {
            if p.first_contact != new.first_contact && p.path.direction != new.path.direction {
                return p.first_contact;
            }
            !gives_way
                && p.path.since.elapsed() < DIAL_RACE_WINDOW
                && keeps_existing(p.path.direction, new.path.direction, mine, link.fingerprint)
        };
        if (existing.paths.iter())
            .filter(|p| p.path.kind == kind && !p.path.handle.is_closed())
            .any(stays)
        {
            new.path.handle.close(CloseReason::Replaced, text);
            return Err(NotRegistered::Refused(
                CloseReason::Replaced,
                LinkDetail::new(code::LINK_EXISTS, ALREADY_LINKED),
            ));
        }
        for p in existing.paths.iter().filter(|p| p.path.kind == kind) {
            p.path.handle.close(CloseReason::Replaced, text);
        }
        existing.paths.retain(|p| p.path.kind != kind);
        for device in link.devices {
            if !existing.devices.contains(&device) {
                existing.devices.push(device);
            }
        }
        if kind == PathKind::Link {
            existing.enrolling = link.enrolling;
            existing.news = link.news;
            existing.shown = link.shown;
            existing.told = link.told;
        }
        existing.paths.push(new);
        up();
        Ok(generation)
    }

    /// The path of `generation` to `fingerprint` ended; the link ends with
    /// its last path. `None` when the path was not registered (any more).
    pub(crate) fn unregister(&self, fingerprint: KeyFingerprint, generation: u64) -> Option<Ended> {
        let mut live = self.live.lock();
        let link = live.get_mut(&fingerprint)?;
        let at = link.paths.iter().position(|p| p.generation == generation)?;
        let path = link.paths.remove(at);
        let ended = Ended {
            peer: path.peer,
            identities: path.identities,
            devices: link.devices.clone(),
            kind: path.path.kind,
            routes: path.path.routes,
            enrolling: !link.enrolling.is_empty(),
            last: link.paths.is_empty(),
        };
        if ended.last {
            live.remove(&fingerprint);
        }
        Some(ended)
    }

    /// Whether the device with key `fingerprint` is linked (over any path). A link that has
    /// closed counts until it has left the table; see [`is_up`](Self::is_up).
    pub(crate) fn is_linked(&self, fingerprint: &KeyFingerprint) -> bool {
        self.live.lock().contains_key(fingerprint)
    }

    /// Whether a link to the device with key `fingerprint` is up: what a dial of that device
    /// may leave it at. One that closed, by this side or the other, is not, even before its
    /// end is handled.
    pub(crate) fn is_up(&self, fingerprint: &KeyFingerprint) -> bool {
        self.live
            .lock()
            .get(fingerprint)
            .is_some_and(|l| l.paths.iter().any(|p| !p.path.handle.is_closed()))
    }

    /// Whether this device holds a link path to the device with key `fingerprint` that it
    /// dialled and that is not closed: the first of a pair of dials, when a second of the same
    /// device (made at the same time) comes after it.
    pub(crate) fn has_dialed_link(&self, fingerprint: &KeyFingerprint) -> bool {
        self.live.lock().get(fingerprint).is_some_and(|l| {
            l.paths.iter().any(|p| {
                p.path.kind == PathKind::Link
                    && p.path.direction == Direction::Dialed
                    && !p.path.handle.is_closed()
            })
        })
    }

    /// The face of a path to the device with key `fingerprint` that is up, a link's first.
    pub(crate) fn face_of(&self, fingerprint: &KeyFingerprint) -> Option<FaceId> {
        let live = self.live.lock();
        let paths = live.get(fingerprint)?.paths.iter();
        let mut up = paths.filter(|p| !p.path.handle.is_closed());
        let first = up.clone().find(|p| p.path.kind == PathKind::Link);
        first.or_else(|| up.next()).map(|p| p.path.face)
    }

    /// The link path to the device with key `fingerprint`, whichever peer entry or other
    /// device made it.
    pub(crate) fn link_to_key(&self, fingerprint: &KeyFingerprint) -> Option<LinkHandle> {
        let live = self.live.lock();
        live.get(fingerprint)?.link().map(|p| p.path.handle.clone())
    }

    /// Whether the device with key `fingerprint` is linked and has shown a
    /// certificate of a namespace this device holds.
    pub(crate) fn is_identified(&self, fingerprint: &KeyFingerprint) -> bool {
        self.live
            .lock()
            .get(fingerprint)
            .is_some_and(|l| l.paths.iter().any(|p| !p.identities.is_empty()))
    }

    /// The sender of the link to the device with key `fingerprint` (its
    /// link path, else its direct path).
    pub(crate) fn sender_to(&self, fingerprint: &KeyFingerprint) -> Option<Arc<Face>> {
        let live = self.live.lock();
        let path = live.get(fingerprint)?.shown_by()?;
        Some(Arc::clone(&path.path.sender))
    }

    /// The key of the device linked as `peer`, and the sender of its link
    /// path.
    pub(crate) fn peer_sender(&self, peer: PeerId) -> Option<(KeyFingerprint, Arc<Face>)> {
        let live = self.live.lock();
        live.iter().find_map(|(fp, l)| {
            let path = l.link().filter(|p| p.peer == Some(peer))?;
            Some((*fp, Arc::clone(&path.path.sender)))
        })
    }

    /// The devices linked over a full link path with an identity in
    /// `namespace`, each with that identity.
    pub(crate) fn members(&self, namespace: &Name) -> Vec<Member> {
        let live = self.live.lock();
        live.iter()
            .filter(|(_, l)| l.enrolling.is_empty())
            .filter_map(|(fp, l)| {
                let path = l.link()?;
                let mut identities = path.identities.iter();
                let identity = identities.find(|id| &id.namespace == namespace)?;
                Some(Member {
                    fingerprint: *fp,
                    identity: identity.clone(),
                    handle: path.path.handle.clone(),
                })
            })
            .collect()
    }

    /// The devices the link to `fingerprint` was admitted by now, in the
    /// namespaces this device holds: whom a departure told over that link is
    /// told by. Empty for a link that is none of a full link's (an enrollment
    /// link, an introduction link, a link with no identity of a held
    /// namespace): what such a peer says is not heard.
    pub(crate) fn peer_devices(&self, fingerprint: &KeyFingerprint) -> Vec<Name> {
        let live = self.live.lock();
        live.get(fingerprint)
            .filter(|l| l.enrolling.is_empty())
            .and_then(LiveLink::link)
            .map(|p| {
                p.identities
                    .iter()
                    .filter(|id| id.served.is_none())
                    .map(|id| id.device.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Direct paths up now.
    pub(crate) fn direct_count(&self) -> usize {
        self.live
            .lock()
            .values()
            .filter(|l| l.paths.iter().any(|p| p.path.kind == PathKind::Direct))
            .count()
    }

    /// The live link path of kind [`PathKind::Link`] to `peer`, if any (the
    /// one its dial loop keeps).
    pub(crate) fn link_to(&self, peer: PeerId) -> Option<LinkHandle> {
        self.link_path(peer).map(|(handle, _)| handle)
    }

    /// [`link_to`](Self::link_to), with what is cancelled once that path has left the table and the forwarder: closed, it
    /// is found here until then.
    pub(crate) fn link_path(&self, peer: PeerId) -> Option<(LinkHandle, CancellationToken)> {
        let live = self.live.lock();
        let mut links = live.values().filter_map(LiveLink::link);
        let path = links.find(|p| p.peer == Some(peer))?;
        Some((path.path.handle.clone(), path.path.gone.clone()))
    }

    /// The direct path up to the device with key `fingerprint`, or to
    /// `peer`, with that device's key. A path that ended, or that this side
    /// closed, is not up even before its end is handled.
    pub(crate) fn direct_to(
        &self,
        fingerprint: Option<KeyFingerprint>,
        peer: Option<PeerId>,
    ) -> Option<(KeyFingerprint, LinkHandle)> {
        let live = self.live.lock();
        live.iter().find_map(|(fp, l)| {
            l.paths
                .iter()
                .filter(|p| Some(*fp) == fingerprint || (peer.is_some() && p.peer == peer))
                .find(|p| p.path.kind == PathKind::Direct && !p.path.handle.is_closed())
                .map(|p| (*fp, p.path.handle.clone()))
        })
    }

    /// The direct paths up now (as [`LinkTable::direct_to`] counts them).
    pub(crate) fn direct_paths(&self) -> Vec<DirectUp> {
        let live = self.live.lock();
        live.iter()
            .flat_map(|(fp, l)| {
                l.paths
                    .iter()
                    .filter(|p| p.path.kind == PathKind::Direct && !p.path.handle.is_closed())
                    .map(|p| DirectUp {
                        fingerprint: *fp,
                        peer: p.peer,
                        device: p.identities.first().map(|id| id.device.clone()),
                        handle: p.path.handle.clone(),
                        gone: p.path.gone.clone(),
                    })
            })
            .collect()
    }

    /// The addresses linked devices see this device at, through the socket
    /// bound at `local` now: its reflexive candidates there. From full links
    /// only (an enrollment link's other side is not confirmed).
    pub(crate) fn observed(&self, local: SocketAddr) -> Vec<SocketAddr> {
        let live = self.live.lock();
        let mut out: Vec<SocketAddr> = Vec::new();
        for link in live.values().filter(|l| l.enrolling.is_empty()) {
            for p in &link.paths {
                if p.path.handle.local_address() == Some(local)
                    && let Some(addr) = p.path.handle.observed_address()
                    && !out.contains(&addr)
                {
                    out.push(addr);
                }
            }
        }
        out
    }

    /// Every live link with its paths, for status.
    pub(crate) fn views(&self) -> Vec<LinkView> {
        let now = Instant::now();
        let live = self.live.lock();
        live.iter()
            .map(|(fp, l)| LinkView {
                granted: l.paths.iter().find_map(|p| p.grant.clone()),
                fingerprint: *fp,
                peer: l.shown_by().and_then(|p| p.peer),
                device: l
                    .shown_by()
                    .and_then(|p| p.identities.first())
                    .map(|id| id.device.clone()),
                paths: l
                    .paths
                    .iter()
                    .map(|p| PathStatus {
                        kind: p.path.kind,
                        face: p.path.face,
                        remote: Some(p.path.handle.remote_address()),
                        rtt: Some(p.path.handle.rtt()),
                        age: now.saturating_duration_since(p.path.since),
                        reliability: p.path.sender.link_service.snapshot().lp_reliability,
                        via: None,
                    })
                    .collect(),
                side: l.paths.iter().fold(SideStats::default(), |mut all, p| {
                    all += p.path.handle.side_stats();
                    all
                }),
            })
            .collect()
    }

    /// Close each path to `fingerprint` that only a grant admitted and
    /// `closes` says so of the identities it was admitted by, saying `text`;
    /// `true` when one was closed.
    pub(crate) fn close_granted(
        &self,
        fingerprint: &KeyFingerprint,
        reason: CloseReason,
        text: &str,
        closes: impl Fn(&[Identity]) -> bool,
    ) -> bool {
        let live = self.live.lock();
        let mut closed = false;
        for p in live.get(fingerprint).iter().flat_map(|l| &l.paths) {
            if p.grant.is_some() && closes(&p.identities) {
                p.path.handle.close(reason, text);
                closed = true;
            }
        }
        closed
    }

    /// Whom the link to `fingerprint` reaches, by what admitted its paths.
    pub(crate) fn who(&self, fingerprint: &KeyFingerprint) -> Who {
        let live = self.live.lock();
        let paths = live.get(fingerprint).into_iter().flat_map(|l| &l.paths);
        Who::of(*fingerprint, paths.flat_map(|p| &p.identities))
    }

    /// The certificates that identify the device linked by `fingerprint`, with their issuers.
    pub(crate) fn certificates_of(&self, fingerprint: &KeyFingerprint) -> Vec<Name> {
        let live = self.live.lock();
        let paths = live.get(fingerprint).into_iter().flat_map(|l| &l.paths);
        paths
            .flat_map(|p| &p.identities)
            .flat_map(|i| i.certificates.iter().cloned())
            .collect()
    }

    /// The device of `person` linked by `fingerprint`, if it is one.
    #[cfg(feature = "collections")]
    pub(crate) fn device_of(&self, fingerprint: &KeyFingerprint, person: &Name) -> Option<Name> {
        let live = self.live.lock();
        let paths = live.get(fingerprint).into_iter().flat_map(|l| &l.paths);
        crate::anew::device_of(paths.flat_map(|p| &p.identities), person)
    }

    /// The full link paths to devices that proved a person. Not one a code's
    /// dial made and no join has had made again: that join is under way.
    #[cfg(feature = "collections")]
    pub(crate) fn persons_links(&self) -> Vec<PersonsLink> {
        let live = self.live.lock();
        let paths = live.iter().filter_map(|(key, l)| Some((key, l.link()?)));
        paths
            .filter(|(_, p)| p.path.full && !p.by_code && !p.path.handle.is_closed())
            .map(|(key, p)| PersonsLink {
                who: Who::of(*key, &p.identities),
                grant: p.grant.clone(),
                peer: p.peer,
                handle: p.path.handle.clone(),
            })
            .filter(|l| !l.who.persons.is_empty())
            .collect()
    }

    /// The handles of the paths to `fingerprint` that only a grant admitted:
    /// what narrows to a departure when its last entry ends.
    pub(crate) fn granted_handles(&self, fingerprint: &KeyFingerprint) -> Vec<LinkHandle> {
        let live = self.live.lock();
        live.get(fingerprint)
            .iter()
            .flat_map(|l| &l.paths)
            .filter(|p| p.grant.is_some())
            .map(|p| p.path.handle.clone())
            .collect()
    }

    /// Close each path to a device that is `off`, told its key, the names it proved ([`Registration::devices`]) and
    /// the peer the path is of. Called after the mode changed; `off` is asked with the table locked, as
    /// [`register`](Self::register) asks it, and must not call back into the table.
    pub(crate) fn close_off(
        &self,
        off: impl Fn(&KeyFingerprint, &[Name], Option<PeerId>) -> Option<LinkDetail>,
    ) {
        let live = self.live.lock();
        for (key, link) in live.iter() {
            for p in &link.paths {
                if let Some(off) = off(key, &link.devices, p.peer) {
                    p.path.handle.close(CloseReason::Asleep, &off.text);
                }
            }
        }
    }

    /// Close every path admitted as `peer`, which was removed, saying `text`.
    pub(crate) fn close_peer(&self, peer: PeerId, reason: CloseReason, text: &str) {
        let live = self.live.lock();
        let paths = live.values().flat_map(|l| &l.paths);
        for p in paths.filter(|p| p.peer == Some(peer)) {
            p.path.handle.close(reason, text);
        }
    }

    /// Close each path that `ended` says is over as its key is revoked
    /// ([`Judge::key_ended`](crate::admission::Judge::key_ended)), told the
    /// key, [`Registration::by_key`], the peer and the identities it was
    /// admitted by, and whether this device dialled it as that peer. Asked, as
    /// `ended` of [`register`](Self::register) asks it, with the table locked.
    pub(crate) fn close_revoked_keys(
        &self,
        ended: impl Fn(&KeyFingerprint, bool, Option<PeerId>, &[Identity], bool) -> Option<Refusal>,
    ) {
        let live = self.live.lock();
        for (key, link) in live.iter() {
            for p in link.paths.iter().filter(|p| !p.path.handle.is_closed()) {
                let dialed = p.path.kind == PathKind::Link && p.path.direction == Direction::Dialed;
                let Some(refusal) = ended(key, p.by_key, p.peer, &p.identities, dialed) else {
                    continue;
                };
                tracing::warn!(target: "face.quic", face = p.path.face.0, %key, "closing a link: {}", refusal.detail.text);
                p.path.handle.close(refusal.reason, &refusal.detail.text);
            }
        }
    }

    /// Close every path of every link (the device went offline), saying
    /// `text`.
    pub(crate) fn close_all(&self, reason: CloseReason, text: &str) {
        let live = self.live.lock();
        for p in live.values().flat_map(|l| &l.paths) {
            p.path.handle.close(reason, text);
        }
    }

    /// Close the link paths (not direct paths) this device accepted that an
    /// address change lost (`gone`), saying why: a QUIC server cannot follow
    /// its address (RFC 9000 §9), so a link accepted at an address that is
    /// gone is lost to both sides until an idle timeout. The device dials
    /// again from where it is now. A link accepted at an address that stays
    /// is not touched; nor is one whose accepted-at address is not known
    /// ([`LinkHandle::accepted_ip`]): which address went cannot say it is
    /// lost, and a link that is lost ends at the idle timeout or by the other
    /// device's dial, as any does. Returns how many were closed.
    pub(crate) fn close_accepted(&self, gone: Gone<'_>) -> usize {
        let live = self.live.lock();
        let mut closed = 0;
        for link in live.values() {
            for p in link.paths.iter().filter(|p| {
                p.path.kind == PathKind::Link && p.path.direction == Direction::Accepted
            }) {
                let text = match gone {
                    Gone::Every => "this device's address changed: a link it accepted cannot \
                                    follow it, and this device links again from where it is now"
                        .to_string(),
                    Gone::At(addresses) => {
                        let Some(ip) = p
                            .path
                            .handle
                            .accepted_ip()
                            .filter(|ip| addresses.contains(ip))
                        else {
                            continue;
                        };
                        format!(
                            "this device's address {ip} is gone: a link accepted at it cannot \
                             follow it, and this device links again from where it is now"
                        )
                    }
                };
                p.path.handle.close(CloseReason::Released, &text);
                closed += 1;
            }
        }
        closed
    }

    /// This device now holds the certificates `certificates`: close each
    /// enrollment link for a namespace one of them is certified in, and mark
    /// its peer to be dialled again, now as an enrolled device.
    pub(crate) fn relink_enrolled(&self, certificates: &[Name]) {
        self.relink_where(|link, _| {
            let (ns, cert) = link.enrolling.iter().find_map(|ns| {
                certificates
                    .iter()
                    .find(|c| ndn_cert::roles::parse_device_key(ns, c).is_some())
                    .map(|c| (ns, c))
            })?;
            Some(format!(
                "this device enrolled in {ns} ({cert}); it links again as an enrolled device"
            ))
        });
    }

    /// This device's namespaces are `shown` now (sorted): close each full
    /// link whose hello showed others, and mark its peer to be dialled again,
    /// so the other device knows this one in each of them. A link this
    /// device did not dial is dialled again by the other device (the close
    /// is transient).
    pub(crate) fn relink_changed(&self, shown: &[Name]) {
        self.relink_where(|link, _| {
            if !link.enrolling.is_empty() || link.shown == shown {
                return None;
            }
            Some(format!(
                "this device's trusted prefixes changed (now {}); it links again to show them",
                if shown.is_empty() {
                    "none".to_string()
                } else {
                    crate::admission::list(shown)
                }
            ))
        });
    }

    /// What this device would tell each relay now (`now`, by peer: the
    /// followed space groups, `None` for a peer it tells nothing): close each
    /// full link whose hello told others, and mark its peer to be dialled
    /// again, so the relay routes exactly the groups followed now. A link
    /// whose hello told nothing is left alone.
    pub(crate) fn relink_followed(&self, now: impl Fn(PeerId) -> Option<Vec<Name>>) {
        self.relink_where(|link, path| {
            let told = link.told.as_ref()?;
            if !link.enrolling.is_empty() {
                return None;
            }
            let now = path.peer.and_then(&now).unwrap_or_default();
            if *told == now {
                return None;
            }
            Some(format!(
                "the space groups this device follows changed (now {}); it links again to tell \
                 the relay, which routes exactly those groups here",
                if now.is_empty() {
                    "none".to_string()
                } else {
                    crate::admission::list(&now)
                }
            ))
        });
    }

    /// A trust context was adopted: close each full link to a device this
    /// device dialled by its key alone (no identity of it admitted yet) whose
    /// namespace `held` now says this device holds, and mark its peer to be
    /// dialled again, so the device is identified in it and admitted by its
    /// certificate (an introduction's joiner dials the inviter by key before
    /// it trusts its namespace). A link to a peer `introduced` (one a code's
    /// dial added) is made again whatever enrollment its party told this
    /// device it is on: the party chose that verdict, and the dial was never
    /// for an enrollment.
    pub(crate) fn relink_identified(
        &self,
        held: impl Fn(PeerId) -> bool,
        introduced: impl Fn(PeerId) -> bool,
    ) {
        self.relink_where(|link, path| {
            let peer = path.peer?;
            (path.identities.is_empty()
                && (link.enrolling.is_empty() || introduced(peer))
                && held(peer))
            .then(|| {
                "this device now holds the namespace of the device this link reaches; it links \
                 again to identify it"
                    .to_string()
            })
        });
    }

    /// The peer whose link to `fingerprint` a code's dial made, and which has shown
    /// this device to be the one dialled; and whether it is a first contact.
    pub(crate) fn proven_code_dial(&self, fingerprint: &KeyFingerprint) -> Option<(PeerId, bool)> {
        let live = self.live.lock();
        let path = live.get(fingerprint)?.link()?;
        let proven = path.by_code && !path.identities.is_empty();
        Some((path.peer.filter(|_| proven)?, path.first_contact))
    }

    /// The join by whose code this device dialled `peer` is through: close the
    /// link and mark the peer to be dialled again, so that the device admits
    /// this one by what the join gave it.
    pub(crate) fn relink_joined(&self, peer: PeerId) {
        self.relink_where(|_, path| {
            (path.by_code && path.peer == Some(peer)).then(|| {
                "this device joined by the code it dialled this link for; it links again as what \
                 the join made it"
                    .to_string()
            })
        });
    }

    /// Close the link path of each link `why` gives a reason for, with
    /// [`CloseReason::Enrolled`], marking its peer to be dialled again.
    fn relink_where(&self, why: impl Fn(&LiveLink, &LivePath) -> Option<String>) {
        let mut closing = Vec::new();
        {
            let live = self.live.lock();
            for link in live.values() {
                let Some(p) = link.link() else { continue };
                let Some(text) = why(link, p) else { continue };
                closing.push((p.path.handle.clone(), p.path.face, p.peer, text));
            }
        }
        // Marked before closing, so the dial loop that sees the close dials
        // again.
        self.relink
            .lock()
            .extend(closing.iter().filter_map(|(_, _, peer, _)| *peer));
        for (handle, face, _, text) in closing {
            tracing::info!(target: "face.quic", face = face.0, "{text}");
            handle.close(CloseReason::Enrolled, &text);
        }
    }

    /// A version of `ns` was adopted, or this device's CA lets devices ask
    /// again: close each link for its news, and each introduction link whose peer showed a
    /// certificate of `ns`, which wasn't held here then, and which introduced nobody; and mark its peer to be dialled
    /// again, so that the devices judge each other by that. The other device dials again where it dialled.
    pub(crate) fn relink_news(&self, ns: &Name) {
        self.relink_where(|link, path| {
            // One that carried something may be in the middle of its introduction.
            let theirs = |cert: &Name| cert.has_prefix(ns) && path.path.handle.scope_unused();
            (link.news.as_ref() == Some(ns) || link.stranger.as_ref().is_some_and(theirs)).then(
                || {
                    format!(
                        "this device judges those of {ns} by something new; it links again by it"
                    )
                },
            )
        });
    }

    /// Whether all that links this device with that of key `fingerprint` is a
    /// link for a namespace's news: none for who dials it for anything else.
    pub(crate) fn only_news(&self, fingerprint: &KeyFingerprint) -> bool {
        self.live
            .lock()
            .get(fingerprint)
            .is_some_and(|l| l.news.is_some())
    }

    /// Whether a dial of ours to `fingerprint` that the other device closed
    /// for another link has that link here. One for a namespace's news alone
    /// is none, since the dial was for more; but the other device's first
    /// contact is one, whatever it carries here: it stays against the dial
    /// ([`register`](Self::register)).
    pub(crate) fn stands_for_dial(&self, fingerprint: &KeyFingerprint) -> bool {
        let live = self.live.lock();
        live.get(fingerprint).is_some_and(|l| {
            let theirs = |p: &LivePath| p.first_contact && p.path.direction == Direction::Accepted;
            let mut up = l.paths.iter().filter(|p| !p.path.handle.is_closed());
            up.any(|p| l.news.is_none() || theirs(p))
        })
    }

    /// The dial of peer `peer` gave way to the link up to `fingerprint`, and
    /// no peer entry named that link when it came up (this device accepted
    /// it before the host added the peer): it was judged, told and routed as
    /// a stranger's link. Close its full link paths with `text`
    /// ([`CloseReason::Enrolled`]), marking `peer` to be dialled again, so
    /// the link is made again as that peer's whichever side dials it (an
    /// accepted link of a key an entry names is that entry's). So is one the
    /// link memory's entry made (`memorys`). A link of another peer, or with
    /// no full link path (an enrollment link), is left alone. Returns the
    /// link closed.
    pub(crate) fn relink_unowned(
        &self,
        fingerprint: &KeyFingerprint,
        peer: PeerId,
        memorys: impl Fn(PeerId) -> bool,
        text: &str,
    ) -> Option<LinkHandle> {
        let closing = {
            let live = self.live.lock();
            live.get(fingerprint)
                .and_then(LiveLink::link)
                .filter(|p| p.path.full && p.peer.is_none_or(&memorys))
                .map(|p| (p.path.handle.clone(), p.path.face))
        };
        let (handle, face) = closing?;
        // Marked before closing, so the dial loop that sees the close dials
        // again.
        self.relink.lock().insert(peer);
        tracing::info!(target: "face.quic", face = face.0, "{text}");
        handle.close(CloseReason::Enrolled, text);
        Some(handle)
    }

    /// Whether `peer` is to be dialled again once.
    pub(crate) fn take_relink(&self, peer: PeerId) -> bool {
        self.relink.lock().remove(&peer)
    }

    /// `ctx`, newly adopted, revokes certificates: take from each path the
    /// identities in its namespace whose certificate (or an issuer of it) it
    /// revokes ([`drop_identities`](Self::drop_identities)).
    pub(crate) fn close_revoked(&self, ctx: &Arc<SignedTrustContext>) -> Vec<Dropped> {
        self.drop_identities(CloseReason::Revoked, |id| id.revoked_by(ctx), None)
    }

    /// Take from each path the CA endpoints `ended` gives a reason for
    /// ([`CaHolding::lapse`], [`CaHolding::ended_by`]), with the namespace
    /// route beside each (`routes::ca_holder_routes`): the path stays,
    /// losing those routes. Returns the routes each face loses, for
    /// the caller to take from the forwarder.
    pub(crate) fn end_ca_routes(
        &self,
        ended: impl Fn(&CaHolding) -> Option<String>,
    ) -> Vec<(FaceId, Vec<Name>)> {
        let mut gone: Vec<(FaceId, Vec<Name>)> = Vec::new();
        let mut live = self.live.lock();
        for p in live.values_mut().flat_map(|l| &mut l.paths) {
            let face = p.path.face;
            let lost = p.end_ca(|holding| {
                let text = ended(holding);
                if let Some(text) = &text {
                    tracing::warn!(target: "face.quic", face = face.0, "{text}");
                }
                text.is_some()
            });
            if !lost.is_empty() {
                gone.push((p.path.face, lost));
            }
        }
        gone
    }

    /// The certificate of an identity of a live link lapsed (the clock passed
    /// its NotAfter): as for a revocation, take the identity from its path,
    /// closing a path left with none ([`CloseReason::Unrecognized`]: the key has
    /// no valid certificate now, as a hello with the lapsed one is refused), and
    /// return what a link that stays loses.
    pub(crate) fn close_lapsed(&self, now: SystemTime) -> Vec<Dropped> {
        self.drop_identities(CloseReason::Unrecognized, |id| id.lapse(now), Some(RENEW))
    }

    /// When the first certificate of an identity, or of a CA holding, of a
    /// live link lapses.
    pub(crate) fn next_lapse(&self) -> Option<SystemTime> {
        self.live
            .lock()
            .values()
            .flat_map(|link| &link.paths)
            .flat_map(|p| {
                let ids = p.identities.iter().filter_map(|id| id.lapses.as_ref());
                ids.chain(p.ca.iter().filter_map(|c| c.lapses.as_ref()))
            })
            .map(|(_, at)| *at)
            .min()
    }

    /// Wakes the task that ends the links of lapsed certificates when a link is
    /// admitted (its identities may lapse before the ones it slept for).
    pub(crate) fn lapse_wake(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.lapse_wake)
    }

    /// Take from each path the identities `ended` gives a reason for (every one
    /// that has: a path may lose several). A path left with no identity is
    /// closed with `reason` and the words `text; this link is closed[: advice]`.
    /// One that another membership still admits loses the routes of what ended
    /// (returned, for the caller to take from the forwarder). It stays when it
    /// would be under the same terms if it were judged now; when it would not
    /// (the identity that decided it ended, and the next is a guest's, or not
    /// the device its peer entry expects), or when a grant admitted it (its
    /// scope names the person's devices), it is closed with
    /// [`CloseReason::Enrolled`] and made again.
    fn drop_identities(
        &self,
        reason: CloseReason,
        ended: impl Fn(&Identity) -> Option<String>,
        advice: Option<&str>,
    ) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        let mut live = self.live.lock();
        for p in live.values_mut().flat_map(|l| &mut l.paths) {
            let decided = p.terms.first().copied();
            let mut lost: Vec<(Identity, String)> = Vec::new();
            for (id, terms) in std::mem::take(&mut p.identities)
                .into_iter()
                .zip(std::mem::take(&mut p.terms))
            {
                match ended(&id) {
                    Some(text) => lost.push((id, text)),
                    None => {
                        p.identities.push(id);
                        p.terms.push(terms);
                    }
                }
            }
            let Some((first, text)) = lost.first() else {
                continue;
            };
            let (face, kind) = (p.path.face, p.path.kind);
            let devices: Vec<Name> = p.identities.iter().map(|i| i.device.clone()).collect();
            let left = crate::admission::list(&devices);
            let closing = if devices.is_empty() {
                Some((reason, closed_text(text, advice)))
            } else if p.grant.is_some() || p.terms.first().copied() != decided {
                let again = format!("it is made again, admitted by {left}");
                Some((CloseReason::Enrolled, closed_text(text, Some(&again))))
            } else {
                None
            };
            match closing {
                Some((reason, text)) if !p.path.handle.is_closed() => {
                    tracing::warn!(target: "face.quic", face = face.0, peer = %first.device, "{text}");
                    // Marked before closing, so the dial loop that sees the
                    // close dials again; a direct path is punched again.
                    if reason == CloseReason::Enrolled && kind == PathKind::Link {
                        self.relink.lock().extend(p.peer);
                    }
                    p.path.handle.close(reason, &text);
                }
                Some(_) => {}
                None => tracing::warn!(
                    target: "face.quic",
                    face = face.0,
                    peer = %first.device,
                    "{text}; the link stays, admitted by {left}, without the routes of what ended"
                ),
            }
            for (id, _) in lost {
                let mut gone: Vec<Name> = p
                    .path
                    .routes
                    .extract_if(.., |r| id.routes(&r.prefix))
                    .map(|r| r.prefix)
                    .collect();
                gone.extend(p.end_ca(|c| c.endpoint.has_prefix(&id.namespace)));
                if p.identities.is_empty() {
                    // The path is over: nothing it routed is held for its device.
                    p.path.routes.clear();
                }
                dropped.push(Dropped {
                    namespace: id.namespace,
                    routes: (face, gone),
                    handle: (kind == PathKind::Link).then(|| p.path.handle.clone()),
                });
            }
        }
        dropped
    }

    /// Route over each link path to a relay the namespaces `routed` gives
    /// for its peer now (`None`: leave it): the path's record gains the
    /// new ones and loses the ones no longer given, a prefix another of
    /// its routes still needs staying routed. What each face gains and
    /// loses, for the caller to give the forwarder.
    pub(crate) fn reroute_relays(
        &self,
        routed: impl Fn(PeerId) -> Option<Vec<Name>>,
    ) -> Vec<Rerouted> {
        let mut out = Vec::new();
        let mut live = self.live.lock();
        for link in live.values_mut() {
            for p in &mut link.paths {
                let Some(now) = p.peer.and_then(&routed) else {
                    continue;
                };
                let path = &mut p.path;
                let Some(relay) = path.relay.as_mut() else {
                    continue;
                };
                let mut added = Vec::new();
                for ns in now.iter().filter(|ns| !relay.namespaces.contains(ns)) {
                    let route = Route {
                        prefix: ns.clone(),
                        cost: relay.cost,
                    };
                    if !path.routes.iter().any(|r| r.prefix == *ns) {
                        added.push(route.clone());
                    }
                    path.routes.push(route);
                }
                let mut removed = Vec::new();
                for ns in relay.namespaces.iter().filter(|ns| !now.contains(ns)) {
                    if let Some(at) = path.routes.iter().position(|r| r.prefix == *ns) {
                        path.routes.remove(at);
                    }
                    if !path.routes.iter().any(|r| r.prefix == *ns) {
                        removed.push(ns.clone());
                    }
                }
                relay.namespaces.clone_from(&now);
                if !added.is_empty() || !removed.is_empty() {
                    out.push(Rerouted {
                        face: path.face,
                        added,
                        removed,
                    });
                }
            }
        }
        out
    }

    /// Route over each full link path the prefixes of the joiner's set it
    /// is wanted for now (`set`, when given, replaces the set first): the
    /// path's face gains the new ones and loses the ones no longer wanted.
    /// A prefix one of the path's own routes already has is left to that
    /// route (never overwritten with this one's cost, never removed on its
    /// behalf). `apply` is told each face's change **while the table is
    /// locked**: a path that ends leaves the table before its face is
    /// removed, so a change is never given to a face that is gone. It must
    /// not call back into the links.
    pub(crate) fn reroute_joined(&self, set: Option<JoinedSet>, mut apply: impl FnMut(&Rerouted)) {
        let mut live = self.live.lock();
        let mut joined = self.joined.lock();
        if let Some(set) = set {
            *joined = set;
        }
        for (fingerprint, link) in live.iter_mut() {
            for p in &mut link.paths {
                let wanted = joined.wanted(fingerprint, &p.identities);
                let cost = joined.cost(&p.identities);
                let path = &mut p.path;
                let routed = path.routable_joined && !path.handle.is_closed();
                let now: Vec<Name> = if routed {
                    wanted
                        .iter()
                        .filter(|ns| !path.routes.iter().any(|r| r.prefix == **ns))
                        .cloned()
                        .collect()
                } else {
                    Vec::new()
                };
                let added: Vec<Route> = now
                    .iter()
                    .filter(|ns| !path.joined.contains(ns))
                    .map(|ns| Route {
                        prefix: ns.clone(),
                        cost,
                    })
                    .collect();
                let removed: Vec<Name> = path
                    .joined
                    .iter()
                    .filter(|ns| !now.contains(ns))
                    .filter(|ns| !path.routes.iter().any(|r| r.prefix == **ns))
                    .cloned()
                    .collect();
                path.joined = now;
                if !added.is_empty() || !removed.is_empty() {
                    apply(&Rerouted {
                        face: path.face,
                        added,
                        removed,
                    });
                }
            }
        }
    }

    /// Give the link paths of `key`'s link (dialled or accepted, admitted by a
    /// grant, a peer entry or a policy) the routes of `routes` they lack (a
    /// route a path has is left alone), and tell `apply` the face and what
    /// was added, with the table locked (it must not call back into the
    /// links). With `full_only`, an enrollment, introduction or departure path
    /// gets none; without (a first contact this device dialled, which its
    /// party may have told is an enrollment link), every link path does.
    pub(crate) fn add_routes(
        &self,
        key: &KeyFingerprint,
        routes: &[Route],
        full_only: bool,
        mut apply: impl FnMut(FaceId, &[Route]),
    ) {
        let mut live = self.live.lock();
        let Some(link) = live.get_mut(key) else {
            return;
        };
        for p in &mut link.paths {
            let path = &mut p.path;
            if (full_only && !path.full) || path.kind != PathKind::Link {
                continue;
            }
            let added: Vec<Route> = routes
                .iter()
                .filter(|r| !path.routes.iter().any(|have| have.prefix == r.prefix))
                .cloned()
                .collect();
            if !added.is_empty() {
                path.routes.extend(added.iter().cloned());
                apply(path.face, &added);
            }
        }
    }
}

/// The words a link closed for the loss of its last identity carries: why, that
/// the link is closed, and (when there is something to do) what to do.
pub(crate) fn closed_text(why: &str, advice: Option<&str>) -> String {
    match advice {
        Some(advice) => format!("{why}; this link is closed: {advice}"),
        None => format!("{why}; this link is closed"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ndn_cert::roles::Role;
    use ndn_face_quic::{
        Admission, Link, LinkEndpoint, LinkHello, LinkKey, LinkKeySource, LinkTransportConfig,
    };
    use ndn_security::Ed25519Signer;
    use ndn_transport::FaceKind;

    use super::*;

    const T: Duration = Duration::from_secs(10);
    /// The device every path of these tests goes to, by its key.
    const PHONE: KeyFingerprint = KeyFingerprint([7; 32]);

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// The phone, a member of `namespace`.
    fn phone_of(namespace: &str) -> Identity {
        Identity {
            namespace: n(namespace),
            version: 1,
            device: n(&format!("{namespace}/member/phone")),
            role: Role::Member,
            certificates: vec![n(&format!("{namespace}/member/phone/KEY/k/CA/v=1"))],
            served: None,
            lapses: None,
        }
    }

    /// Two ends over loopback, and what keeps them open.
    struct Wire {
        listener: LinkEndpoint,
        dialler: LinkEndpoint,
        others: Vec<Link>,
        faces: u64,
    }

    impl Wire {
        fn new() -> Self {
            let end = |seed: u8, listen| {
                let name = n(&format!("/w/member/d{seed}/KEY/k"));
                let signer = Arc::new(Ed25519Signer::from_seed(&[seed; 32], name));
                let key: Arc<dyn LinkKeySource> = Arc::new(LinkKey::from_signer(signer).unwrap());
                let at = "127.0.0.1:0".parse().unwrap();
                LinkEndpoint::bind(at, key, &LinkTransportConfig::default(), listen).unwrap()
            };
            Self {
                listener: end(1, true),
                dialler: end(2, false),
                others: Vec::new(),
                faces: 0,
            }
        }

        /// A path of `kind` to the phone, admitted by `identities`.
        async fn path(&mut self, kind: PathKind, identities: Vec<Identity>) -> Registration {
            self.faces += 1;
            let face = FaceId(self.faces);
            let end = async |hs: Result<ndn_face_quic::Handshaken, ndn_face_quic::LinkError>| {
                let mut hs = hs.unwrap();
                hs.exchange_hello(&LinkHello::default(), T).await.unwrap();
                hs.admit(face, T, Admission::default()).await.unwrap()
            };
            let at = self.listener.local_addr().unwrap();
            let (ours, theirs) = tokio::join!(
                async { end(self.dialler.connect(at, None).await).await },
                async {
                    let incoming = self.listener.accept().await.unwrap();
                    end(incoming.handshake().await).await
                }
            );
            self.others.push(theirs);
            let service = ndn_transport::default_link_service_for_kind(FaceKind::Quic);
            let routes = identities.iter().map(|id| Route {
                prefix: id.device.clone(),
                cost: 1,
            });
            Registration {
                fingerprint: PHONE,
                peer: None,
                devices: identities.iter().map(|id| id.device.clone()).collect(),
                shown: Vec::new(),
                told: None,
                enrolling: Vec::new(),
                news: None,
                stranger: None,
                path: LinkPath {
                    face,
                    handle: ours.handle,
                    direction: Direction::Dialed,
                    kind,
                    gone: CancellationToken::new(),
                    since: Instant::now(),
                    sender: Arc::new(Face::from_parts(Arc::new(ours.face), service)),
                    routes: routes.collect(),
                    relay: None,
                    full: kind == PathKind::Link,
                    routable_joined: true,
                    joined: Vec::new(),
                },
                terms: vec![Terms::default(); identities.len()],
                by_key: identities.is_empty(),
                by_code: false,
                first_contact: false,
                identities,
                grant: None,
                ca: Vec::new(),
            }
        }
    }

    /// Register `path`; whether it is up, asked later.
    fn put(table: &LinkTable, path: Registration) -> impl Fn() -> bool + use<> {
        let handle = path.path.handle.clone();
        let registered = table.register(path, None, || None, || ());
        assert!(registered.is_ok(), "registered");
        move || !handle.is_closed()
    }

    fn revoking(namespace: &str) -> Arc<SignedTrustContext> {
        Arc::new(
            SignedTrustContext::hierarchical(n(namespace))
                .with_version(2)
                .with_revocation(n(&format!("{namespace}/member/phone/KEY/k"))),
        )
    }

    fn revoke(table: &LinkTable, namespace: &str) -> Vec<Dropped> {
        table.close_revoked(&revoking(namespace))
    }

    /// The phone's direct path showed that it is of `/a`, and its link shows `/c` alone; whichever comes first, what
    /// `end` ends of `/a` closes the direct path, and no more. `edit` says what else admitted the direct path.
    async fn ends_the_direct_path(edit: impl Fn(&mut Registration), end: impl Fn(&LinkTable)) {
        let mut wire = Wire::new();
        for direct_first in [true, false] {
            let table = LinkTable::default();
            let mut a = wire.path(PathKind::Direct, vec![phone_of("/a")]).await;
            edit(&mut a);
            let mut c = wire.path(PathKind::Link, vec![phone_of("/c")]).await;
            c.peer = Some(PeerId(2));
            let (direct, link) = if direct_first {
                let direct = put(&table, a);
                (direct, put(&table, c))
            } else {
                let link = put(&table, c);
                (put(&table, a), link)
            };
            end(&table);
            assert!(!direct(), "it stays up (direct path first: {direct_first})");
            assert!(
                link(),
                "/c admits the link (direct path first: {direct_first})"
            );
        }
    }

    #[tokio::test]
    async fn a_revocation_ends_the_path_it_is_of_whatever_admits_the_other() {
        ends_the_direct_path(|_| (), |table| drop(revoke(table, "/a"))).await;
    }

    #[tokio::test]
    async fn a_lapse_ends_the_path_it_is_of_whatever_admits_the_other() {
        let lapsed = |a: &mut Registration| {
            let past = SystemTime::now() - Duration::from_secs(1);
            a.identities[0].lapses = Some((n("/a/member/phone/KEY/k/CA/v=1"), past));
        };
        ends_the_direct_path(lapsed, |table| {
            assert!(table.next_lapse().is_some(), "the lapse is waited for");
            table.close_lapsed(SystemTime::now());
        })
        .await;
    }

    #[tokio::test]
    async fn a_grants_end_ends_the_path_it_admitted_whatever_admits_the_other() {
        let granted = |a: &mut Registration| {
            a.grant = Some(Grant {
                key: PHONE,
                namespaces: vec![n("/a")],
                folder: n("/b/32=data/f"),
                role: crate::grants::GrantRole::Reader,
                until: None,
            });
        };
        ends_the_direct_path(granted, |table| {
            assert_eq!(table.granted_handles(&PHONE).len(), 1);
            table.close_granted(&PHONE, CloseReason::NotServed, "it ended", |_| true);
        })
        .await;
    }

    #[tokio::test]
    async fn a_removed_peer_ends_the_path_it_admitted_whatever_admits_the_other() {
        ends_the_direct_path(
            |a| a.peer = Some(PeerId(1)),
            |table| table.close_peer(PeerId(1), CloseReason::Released, "removed"),
        )
        .await;
    }

    /// A CA certificate's end takes the CA's routes from the path that showed it.
    #[tokio::test]
    async fn a_ca_certificates_end_takes_its_routes_after_another_path_came_up_without_it() {
        let mut wire = Wire::new();
        let table = LinkTable::default();
        let mut a = wire.path(PathKind::Direct, vec![phone_of("/a")]).await;
        a.path.routes.push(Route {
            prefix: n("/a/CA"),
            cost: 1,
        });
        a.ca = vec![CaHolding {
            endpoint: n("/a/CA"),
            certificates: vec![n("/a/CA/KEY/ca/NA/v=1")],
            lapses: None,
            served_root: None,
        }];
        let face = a.path.face;
        let _direct = put(&table, a);
        let _link = put(
            &table,
            wire.path(PathKind::Link, vec![phone_of("/c")]).await,
        );
        let gone = table.end_ca_routes(|_| Some("it is revoked".into()));
        assert_eq!(gone, [(face, vec![n("/a/CA")])]);
    }

    /// A path that loses its identity in `/a` and stays by `/c` keeps no CA of `/a`, though that certificate stands.
    #[tokio::test]
    async fn an_identity_that_goes_takes_the_ca_routes_of_its_namespace() {
        let mut wire = Wire::new();
        let table = LinkTable::default();
        let both = vec![phone_of("/a"), phone_of("/c")];
        let mut path = wire.path(PathKind::Link, both).await;
        path.path.routes.push(Route {
            prefix: n("/a/CA"),
            cost: 1,
        });
        path.ca = vec![CaHolding {
            endpoint: n("/a/CA"),
            certificates: vec![n("/a/CA/KEY/ca/NA/v=1")],
            lapses: None,
            served_root: None,
        }];
        let up = put(&table, path);
        let dropped = revoke(&table, "/a");
        assert!(up(), "it stays by /c");
        assert_eq!(dropped.len(), 1);
        assert!(
            dropped[0].routes.1.contains(&n("/a/CA")),
            "{:?}",
            dropped[0].routes.1
        );
        assert!(
            table.end_ca_routes(|_| Some("it ended".into())).is_empty(),
            "and holds none"
        );
    }

    /// A closed link not yet out of the table is no other half of a simultaneous dial: the new one is taken.
    #[tokio::test]
    async fn a_closed_link_gives_way_to_a_new_one() {
        let mut wire = Wire::new();
        let table = LinkTable::default();
        let mine = Some(KeyFingerprint([1; 32]));
        let first = wire.path(PathKind::Link, vec![phone_of("/a")]).await;
        let handle = first.path.handle.clone();
        assert!(table.register(first, mine, || None, || ()).is_ok());
        let accepted = |mut path: Registration| {
            path.path.direction = Direction::Accepted;
            path
        };
        let second = accepted(wire.path(PathKind::Link, vec![phone_of("/a")]).await);
        assert!(
            table.register(second, mine, || None, || ()).is_err(),
            "ours stays"
        );
        handle.close(CloseReason::Released, "gone");
        let third = accepted(wire.path(PathKind::Link, vec![phone_of("/a")]).await);
        assert!(table.register(third, mine, || None, || ()).is_ok());
    }

    /// A code's first contact and a dial of the other device's cross: both devices keep the first
    /// contact, whichever comes up first at each, whoever has the smaller key, and also when it
    /// carries a namespace's news and nothing else is known of it.
    #[tokio::test]
    async fn a_first_contact_stays_against_the_other_sides_dial() {
        let mut wire = Wire::new();
        for (mine, at_joiner, contact_first) in [1u8, 3].into_iter().flat_map(|mine| {
            [(true, true), (true, false), (false, true), (false, false)]
                .map(|(joiner, first)| (mine, joiner, first))
        }) {
            let table = LinkTable::default();
            let mine = Some(KeyFingerprint([mine; 32]));
            let of = |dialed| match dialed {
                true => Direction::Dialed,
                false => Direction::Accepted,
            };
            let mut contact = wire.path(PathKind::Link, vec![phone_of("/a")]).await;
            contact.first_contact = true;
            contact.path.direction = of(at_joiner);
            contact.news = (!at_joiner).then(|| n("/a"));
            let mut dial = wire.path(PathKind::Link, vec![phone_of("/a")]).await;
            dial.path.direction = of(!at_joiner);
            let ends = [contact.path.handle.clone(), dial.path.handle.clone()];
            let order = match contact_first {
                true => [contact, dial],
                false => [dial, contact],
            };
            for link in order {
                let _ = table.register(link, mine, || None, || ());
            }
            let left = ends.map(|h| !h.is_closed());
            assert_eq!(left, [true, false], "{mine:?} {at_joiner} {contact_first}");
        }
    }

    /// The other device closed our dial for a link: which of those here is it?
    #[tokio::test]
    async fn a_link_for_the_news_stands_for_a_dial_only_as_their_first_contact() {
        let mut wire = Wire::new();
        let news = Some(n("/a"));
        for (news, first_contact, direction, stands) in [
            (None, false, Direction::Accepted, true),
            (None, true, Direction::Dialed, true),
            (news.clone(), false, Direction::Accepted, false),
            (news.clone(), false, Direction::Dialed, false),
            (news.clone(), true, Direction::Dialed, false),
            (news, true, Direction::Accepted, true),
        ] {
            let table = LinkTable::default();
            assert!(!table.stands_for_dial(&PHONE));
            let mut link = wire.path(PathKind::Link, vec![phone_of("/a")]).await;
            let what = format!("{news:?} {first_contact} {direction:?}");
            (link.news, link.first_contact) = (news, first_contact);
            link.path.direction = direction;
            let handle = link.path.handle.clone();
            assert!(table.register(link, None, || None, || ()).is_ok());
            assert_eq!(table.stands_for_dial(&PHONE), stands, "{what}");
            handle.close(CloseReason::Released, "gone");
            assert!(!table.stands_for_dial(&PHONE), "{what}: closed");
        }
    }

    #[tokio::test]
    async fn a_second_dial_of_one_device_waits_for_the_first_and_another_device_does_not() {
        let turns = DialTurns::default();
        let (a, b) = (KeyFingerprint([1; 32]), KeyFingerprint([2; 32]));
        let (first, waited) = turns.take(a).await;
        assert!(!waited);
        // Another device's dial is not held up by the first.
        let (other, waited) = turns.take(b).await;
        assert!(!waited);
        drop(other);
        // The second of the same device waits until the first is given back.
        let second = turns.take(a);
        tokio::pin!(second);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut second)
                .await
                .is_err(),
            "the second dial took its turn with the first holding it"
        );
        drop(first);
        let (second, waited) = second.await;
        assert!(waited, "the second dial did not say it waited");
        drop(second);
        // Nothing is kept for a device nobody dials.
        let (_third, waited) = turns.take(a).await;
        assert!(!waited);
        assert!(turns.0.lock().len() <= 1);
    }

    #[test]
    fn when_both_dial_the_smaller_fingerprints_dial_stays() {
        let small = KeyFingerprint([1; 32]);
        let large = KeyFingerprint([2; 32]);
        // This device has the smaller key: its own dial stays, the
        // other's is closed, whichever came up first.
        assert!(keeps_existing(
            Direction::Dialed,
            Direction::Accepted,
            Some(small),
            large
        ));
        assert!(!keeps_existing(
            Direction::Accepted,
            Direction::Dialed,
            Some(small),
            large
        ));
        // The larger key: the other device's dial stays.
        assert!(keeps_existing(
            Direction::Accepted,
            Direction::Dialed,
            Some(large),
            small
        ));
        assert!(!keeps_existing(
            Direction::Dialed,
            Direction::Accepted,
            Some(large),
            small
        ));
        // Same direction (a redial after a lost link): the newer wins.
        for dir in [Direction::Dialed, Direction::Accepted] {
            assert!(!keeps_existing(dir, dir, Some(small), large));
        }
        assert!(!keeps_existing(
            Direction::Dialed,
            Direction::Accepted,
            None,
            large
        ));
    }

    /// R12 L2(b): the words a link closed for a lapsed certificate carries say which
    /// certificate lapsed and when, that the link is closed, and what to do.
    #[test]
    fn a_link_closed_for_a_lapsed_certificate_says_why_and_what_to_do() {
        use std::time::Duration;
        let cert: Name = "/a/member/phone/KEY/k/NDNCERT/v=1".parse().unwrap();
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let id = Identity {
            namespace: "/a".parse().unwrap(),
            version: 1,
            device: "/a/member/phone".parse().unwrap(),
            role: ndn_cert::roles::Role::Member,
            certificates: vec![cert.clone()],
            served: None,
            lapses: Some((cert.clone(), at)),
        };
        let why = id.lapse(at + Duration::from_secs(1)).expect("lapsed");
        let text = closed_text(&why, Some(RENEW));
        for must in [
            cert.to_string().as_str(),
            "2023-11-14 22:13:20 UTC",
            "NotAfter",
            "this link is closed",
            "renew",
        ] {
            assert!(text.contains(must), "`{must}` is not in: {text}");
        }
    }

    fn device_of(ns: &str, role: ndn_cert::roles::Role, dev: &str) -> Identity {
        let device = n(&format!("{ns}/{}/{dev}", role.as_str()));
        Identity {
            namespace: n(ns),
            version: 1,
            device: device.clone(),
            role,
            certificates: vec![n(&format!("{device}/KEY/k/CA/v=1"))],
            served: None,
            lapses: None,
        }
    }

    fn own_bob() -> JoinedSet {
        JoinedSet::of_collections(crate::joined::CollectionPaths {
            joined: Vec::new(),
            own: Some((n("/ann"), vec![n("/bob")])),
        })
    }

    /// A non-enrollment direct path to one's own Admin or Member device gets
    /// `CollectionPaths::own` and loses it when the identity is dropped or the
    /// path closes.
    #[tokio::test]
    async fn a_direct_path_to_own_admin_or_member_gets_own_collection_routes_and_loses_them() {
        use ndn_cert::roles::Role;
        for role in [Role::Admin, Role::Member] {
            let mut wire = Wire::new();
            let table = LinkTable::default();
            let reg = wire
                .path(PathKind::Direct, vec![device_of("/ann", role, "desk")])
                .await;
            let face = reg.path.face;
            let handle = reg.path.handle.clone();
            let _up = put(&table, reg);

            let mut added = Vec::new();
            table.reroute_joined(Some(own_bob()), |c| {
                if c.face == face {
                    added.extend(c.added.iter().map(|r| r.prefix.clone()));
                }
            });
            assert_eq!(added, vec![n("/bob")], "{role:?} direct path gets /bob");

            // Dropping the identity removes the route on the next reroute.
            let revoking = Arc::new(
                SignedTrustContext::hierarchical(n("/ann"))
                    .with_version(2)
                    .with_revocation(n(&format!("/ann/{}/desk/KEY/k", role.as_str()))),
            );
            let _ = table.close_revoked(&revoking);
            let mut removed = Vec::new();
            table.reroute_joined(None, |c| {
                if c.face == face {
                    removed.extend(c.removed.clone());
                }
            });
            assert_eq!(
                removed,
                vec![n("/bob")],
                "{role:?} loses /bob on drop_identities"
            );
            assert!(handle.is_closed());
        }

        // Closing the direct path without dropping identities also removes /bob.
        let mut wire = Wire::new();
        let table = LinkTable::default();
        let reg = wire
            .path(
                PathKind::Direct,
                vec![device_of("/ann", Role::Admin, "desk")],
            )
            .await;
        let face = reg.path.face;
        let handle = reg.path.handle.clone();
        let _up = put(&table, reg);
        let mut added = Vec::new();
        table.reroute_joined(Some(own_bob()), |c| {
            if c.face == face {
                added.extend(c.added.iter().map(|r| r.prefix.clone()));
            }
        });
        assert_eq!(added, vec![n("/bob")]);
        handle.close(CloseReason::Released, "done");
        let mut removed = Vec::new();
        table.reroute_joined(None, |c| {
            if c.face == face {
                removed.extend(c.removed.clone());
            }
        });
        assert_eq!(removed, vec![n("/bob")], "loses /bob on close");
    }

    /// A direct path to a Node or Guest device, or an enrollment direct path,
    /// gets no `CollectionPaths::own` routes.
    #[tokio::test]
    async fn a_direct_path_to_node_or_guest_gets_no_own_collection_routes() {
        use ndn_cert::roles::Role;
        for role in [Role::Node, Role::Guest] {
            let mut wire = Wire::new();
            let table = LinkTable::default();
            let reg = wire
                .path(PathKind::Direct, vec![device_of("/ann", role, "box")])
                .await;
            let _up = put(&table, reg);
            let mut added = Vec::new();
            table.reroute_joined(Some(own_bob()), |c| {
                added.extend(c.added.iter().map(|r| r.prefix.clone()));
            });
            assert!(added.is_empty(), "{role:?} direct path must get no /bob");
        }

        // An enrollment direct path gets no joined routes even for Admin.
        let mut wire = Wire::new();
        let table = LinkTable::default();
        let mut reg = wire
            .path(
                PathKind::Direct,
                vec![device_of("/ann", Role::Admin, "desk")],
            )
            .await;
        reg.enrolling = vec![n("/ann")];
        reg.path.routable_joined = false;
        let _up = put(&table, reg);
        let mut added = Vec::new();
        table.reroute_joined(Some(own_bob()), |c| {
            added.extend(c.added.iter().map(|r| r.prefix.clone()));
        });
        assert!(added.is_empty(), "enrollment direct path must get no /bob");
    }

    /// `path.full` stays `false` on `PathKind::Direct`: `persons_links` and
    /// `add_routes` are unchanged.
    #[tokio::test]
    async fn direct_path_keeps_full_false_for_persons_links_and_add_routes() {
        use ndn_cert::roles::Role;
        let mut wire = Wire::new();
        let table = LinkTable::default();
        let reg = wire
            .path(
                PathKind::Direct,
                vec![device_of("/ann", Role::Admin, "desk")],
            )
            .await;
        assert!(!reg.path.full, "direct path is never full");
        let _up = put(&table, reg);
        #[cfg(feature = "collections")]
        assert!(
            table.persons_links().is_empty(),
            "persons_links excludes direct paths"
        );
        let extra = vec![Route {
            prefix: n("/extra"),
            cost: 0,
        }];
        let mut applied = Vec::new();
        table.add_routes(&PHONE, &extra, true, |f, r| applied.push((f, r.to_vec())));
        table.add_routes(&PHONE, &extra, false, |f, r| applied.push((f, r.to_vec())));
        assert!(applied.is_empty(), "add_routes excludes direct paths");
    }
}
