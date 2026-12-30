//! Which relays this device uses: the ones its namespaces advertise (in
//! their trust contexts), the ones the person at it added, or none —
//! merged by preference, the `count` most preferred reachable ones linked
//! at once for each namespace this device is a member of, failing over to
//! the next when one is lost and back when it returns.
//!
//! A relay is a peer with [`PeerSpec::relay_use`]. Its link routes the
//! namespaces of this device it is used for (a relay the person added: all
//! of them; a relay a namespace advertises: each namespace of this device
//! that advertises it) and each namespace this device follows (holds the
//! trust context of without a certificate in it: the device's own Interests
//! for it), at a cost by rank —
//! the most preferred relay 0, the next 1, … — so traffic takes the most
//! preferred linked relay and moves to the next when it is lost. Choosing
//! walks the relays by preference (of equal preference, a user's before
//! the namespace's): a relay is chosen when it is linked or its last dial
//! did not fail, until `count` are chosen for each namespace it is used
//! for among those this device holds a certificate in (following a
//! namespace dials no more relays); a more preferred relay whose
//! dial failed, or that closed its link saying it shuts down, is dialled
//! again with backoff while a less preferred one stands in, and once it
//! links again the stand-in is released ([`CloseReason::Released`]).
//! Relays beyond the chosen ones stand by, undialled.
//!
//! A relay is also told, in this device's hello, the space groups it
//! follows ([`Judge::told_follows`], given by the host,
//! [`Links::set_followed_groups`]): the relay routes exactly those groups
//! over the link, so that a Sync Interest of a space this device follows
//! reaches it through the relay (ndn-link.md §10, Decision 42), and no
//! other space of the same owner does.

use std::sync::Arc;

use ndn_face_quic::{CloseReason, GROUPS_BEFORE, KeyFingerprint, ROUTES_MANY_GROUPS};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
use ndn_security::{FOLLOWED_GROUPS_MAX, FOLLOWED_OCTETS_MAX};

use crate::admission::Judge;
use crate::links::Links;
use crate::peer::{LinkMode, PeerId, PeerSpec, RelaySource, RelayUse};
use crate::status::{RelayState, RelayStatus};

/// How this device chooses its relays.
#[derive(Clone, Debug)]
pub struct RelayOptions {
    /// Relays linked at once, for each namespace this device is a member
    /// of.
    pub count: usize,
    /// Use the relays the namespaces this device is enrolled in advertise.
    pub use_namespace: bool,
    /// The mode of a namespace's relays.
    pub namespace_mode: LinkMode,
    /// Ask a namespace's relays to hold Interests while this device sleeps.
    pub namespace_hold: bool,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            count: 1,
            use_namespace: true,
            namespace_mode: LinkMode::Always,
            namespace_hold: false,
        }
    }
}

/// The relays chosen now.
pub(crate) struct Choice {
    /// Linked, or to be linked.
    pub(crate) chosen: Vec<PeerId>,
    /// More preferred than a chosen one, but their last dial failed: dialled
    /// again with backoff.
    pub(crate) retrying: Vec<PeerId>,
}

impl Links {
    /// The relays, most preferred first.
    pub(crate) fn relay_order(&self) -> Vec<(PeerId, Arc<PeerSpec>)> {
        let mut relays: Vec<_> = self
            .peers
            .iter()
            .into_iter()
            .filter(|(_, p)| p.relay_use.is_some())
            .collect();
        relays.sort_by_key(|(id, p)| {
            let used = p.relay_use.as_ref().expect("filtered");
            (
                used.preference,
                matches!(used.source, RelaySource::Namespace(_)),
                *id,
            )
        });
        relays
    }

    pub(crate) fn relay_choice(&self) -> Choice {
        let mut choice = Choice {
            chosen: Vec::new(),
            retrying: Vec::new(),
        };
        let judge = self.judge();
        let own = judge.own_namespaces();
        // How many relays are chosen for each namespace; a device in none
        // counts its relays together.
        let mut chosen_for: Vec<(Name, usize)> = Vec::new();
        for (id, p) in self.relay_order() {
            let mut serves = judge.relay_namespaces_of(&p, &own);
            if serves.is_empty() {
                serves.push(Name::root());
            }
            let needed = serves.iter().any(|ns| {
                chosen_for
                    .iter()
                    .find(|(n, _)| n == ns)
                    .is_none_or(|(_, count)| *count < self.relay_options.count)
            });
            if !needed {
                continue;
            }
            let ctl = self.ctl(id);
            let linked = self.table.link_to(id).is_some();
            if p.mode == LinkMode::Off && !ctl.asked() && !linked {
                continue;
            }
            if linked || !ctl.failing() {
                choice.chosen.push(id);
                for ns in serves {
                    match chosen_for.iter_mut().find(|(n, _)| *n == ns) {
                        Some((_, count)) => *count += 1,
                        None => chosen_for.push((ns, 1)),
                    }
                }
            } else {
                choice.retrying.push(id);
            }
        }
        choice
    }

    /// Whether relay `id` is to be linked now (chosen, or retried).
    pub(crate) fn relay_wanted(&self, id: PeerId) -> bool {
        let choice = self.relay_choice();
        choice.chosen.contains(&id) || choice.retrying.contains(&id)
    }

    /// The route cost of relay `id`: its rank among the relays.
    pub(crate) fn relay_cost(&self, id: PeerId) -> u32 {
        self.relay_order()
            .iter()
            .position(|(r, _)| *r == id)
            .map_or(0, |rank| u32::try_from(rank).unwrap_or(u32::MAX))
    }

    /// Tell every relay's dial loop to look at the choice again.
    pub(crate) fn reselect_relays(&self) {
        for (id, _) in self.relay_order() {
            self.ctl(id).poke();
        }
    }

    /// Relay `id`'s place in the choice, for status.
    pub(crate) fn relay_status(&self, id: PeerId, peer: &PeerSpec) -> Option<RelayStatus> {
        let used = peer.relay_use.clone()?;
        let choice = self.relay_choice();
        let ctl = self.ctl(id);
        // The last dial's failure, quoted first in a `down` state's sentence.
        let last = ctl.last_error();
        let last_text = last.as_ref().map(|d| d.text.clone()).unwrap_or_default();
        let (state, detail) = if self.table.link_to(id).is_some() {
            let cost = self.relay_cost(id);
            (
                RelayState::Linked,
                LinkDetail::new(code::RELAY_LINKED, format!("route cost {cost}"))
                    .with("cost", cost),
            )
        } else if peer.mode == LinkMode::Off && !ctl.asked() {
            (
                RelayState::Off,
                LinkDetail::new(code::RELAY_OFF, "its mode is off; it links when asked"),
            )
        } else if choice.retrying.contains(&id) {
            let standing_in: Vec<String> =
                choice.chosen.iter().map(|c| self.peers.label(*c)).collect();
            let meanwhile = if standing_in.is_empty() {
                "no other relay stands in, so this device is reached through no relay meanwhile"
                    .to_string()
            } else {
                format!("{} stands in", standing_in.join(", "))
            };
            let mut detail = LinkDetail::new(
                code::RELAY_DOWN,
                format!("{last_text}; dialled again with backoff; {meanwhile}"),
            );
            if !standing_in.is_empty() {
                detail = detail.with("standing_in", standing_in.join(", "));
            }
            detail.causes.extend(last);
            (RelayState::Down, detail)
        } else if choice.chosen.contains(&id) {
            match peer.mode {
                LinkMode::OnDemand { .. } => (
                    RelayState::Trying,
                    LinkDetail::new(
                        code::RELAY_CHOSEN_ON_DEMAND,
                        "chosen; on demand, it links on traffic or when the host is active",
                    ),
                ),
                _ => (
                    RelayState::Trying,
                    LinkDetail::new(code::RELAY_CHOSEN, "chosen; dialling"),
                ),
            }
        } else if ctl.failing() {
            let mut detail = LinkDetail::new(
                code::RELAY_DOWN_NOT_NEEDED,
                format!(
                    "{last_text}; not needed while {} more preferred relay(s) are chosen",
                    choice.chosen.len()
                ),
            )
            .with("chosen", choice.chosen.len());
            detail.causes.extend(last);
            (RelayState::Down, detail)
        } else {
            (
                RelayState::Standby,
                LinkDetail::new(
                    code::RELAY_STANDBY,
                    format!(
                        "not needed: {} more preferred relay(s) are chosen (count = {})",
                        choice.chosen.len(),
                        self.relay_options.count
                    ),
                )
                .with("chosen", choice.chosen.len())
                .with("count", self.relay_options.count),
            )
        };
        Some(RelayStatus {
            source: used.source,
            preference: used.preference,
            state,
            detail,
        })
    }

    /// Bring the relays the namespaces advertise up to date: add the ones
    /// newly advertised (unless the host removed them, or a peer of the
    /// host's names the same device or key), update the ones whose
    /// endpoints, key or preference changed, and remove the ones no longer
    /// advertised.
    pub(crate) fn sync_namespace_relays(self: &Arc<Self>) {
        let mine = self.my_fingerprint();
        let own_devices = self.own_devices();
        let mut advertised: Vec<PeerSpec> = Vec::new();
        if self.relay_options.use_namespace {
            let judge = self.judge();
            for ctx in self.trust.keyring().contexts() {
                let ns = ctx.namespace().clone();
                if ns.is_empty() || judge.own_role_in(&ns).is_none() {
                    continue;
                }
                for relay in ctx.relays() {
                    let key = relay.key.map(KeyFingerprint);
                    if own_devices.contains(&relay.device) || (key.is_some() && key == mine) {
                        continue;
                    }
                    advertised.push(PeerSpec {
                        label: relay.device.to_string(),
                        key,
                        device: Some(relay.device.clone()),
                        endpoints: relay.endpoints.clone(),
                        mode: self.relay_options.namespace_mode,
                        hold: self.relay_options.namespace_hold,
                        relay_use: Some(RelayUse {
                            source: RelaySource::Namespace(ns.clone()),
                            preference: relay.preference,
                        }),
                        ..PeerSpec::default()
                    });
                }
            }
        }
        let same = |a: &PeerSpec, b: &PeerSpec| {
            (a.device.is_some() && a.device == b.device) || (a.key.is_some() && a.key == b.key)
        };
        let current = self.peers.iter();
        for (id, p) in &current {
            let Some(RelayUse {
                source: RelaySource::Namespace(ns),
                ..
            }) = &p.relay_use
            else {
                continue;
            };
            match advertised.iter().find(|a| same(a, p)) {
                None => {
                    tracing::info!(
                        target: "face.quic",
                        peer = %p.label,
                        "{ns} no longer advertises relay {}; this device stops using it",
                        p.label
                    );
                    self.drop_peer(*id, "the namespace no longer advertises this relay");
                }
                Some(a)
                    if a.endpoints != p.endpoints
                        || a.key != p.key
                        || a.relay_use != p.relay_use =>
                {
                    self.peers.update(*id, |spec| {
                        spec.endpoints = a.endpoints.clone();
                        spec.key = a.key;
                        spec.relay_use = a.relay_use.clone();
                    });
                    tracing::info!(
                        target: "face.quic",
                        peer = %p.label,
                        "{ns} changed its relay {} (endpoints {:?}, preference {})",
                        p.label,
                        a.endpoints,
                        a.relay_use.as_ref().map_or(0, |u| u.preference)
                    );
                    self.ctl(*id).kick();
                    self.reselect_relays();
                }
                Some(_) => {}
            }
        }
        for a in advertised {
            // One a code or the memory dials is no word of the host's: the relay gets its entry beside it.
            let listed = |(id, p): &(PeerId, Arc<PeerSpec>)| same(p, &a) && self.is_hosts(*id);
            if current.iter().any(listed) || self.dismissed.lock().contains(&a.label) {
                continue;
            }
            let Some(RelaySource::Namespace(ns)) = a.relay_use.as_ref().map(|u| u.source.clone())
            else {
                continue;
            };
            tracing::info!(
                target: "face.quic",
                peer = %a.label,
                "{ns} advertises relay {} (endpoints {:?}); this device uses it",
                a.label,
                a.endpoints
            );
            self.add_peer(a);
        }
    }

    /// Stop using peer `id` for `why`, as [`Links::remove_peer`] does,
    /// without marking it dismissed.
    pub(crate) fn drop_peer(&self, id: PeerId, why: &str) {
        let listed = self.peers.remove(id).is_some();
        // A link may outlive its entry ([`Links::forget_dialled`]).
        self.table.close_peer(id, CloseReason::Released, why);
        if !listed {
            return;
        }
        self.unroute_demand(id);
        self.ctl(id).poke();
        self.reselect_relays();
        self.wanted_changed();
    }
}

impl Judge<'_> {
    /// The namespaces of this device the relay `peer` counts for when
    /// relays are chosen, among `own` (the ones it holds a certificate
    /// in): all of them for a relay the person added; for a relay a
    /// namespace advertises, each of them whose trust context advertises it
    /// (by device name or key).
    pub(crate) fn relay_namespaces_of(&self, peer: &PeerSpec, own: &[Name]) -> Vec<Name> {
        match peer.relay_use.as_ref().map(|u| &u.source) {
            Some(RelaySource::Namespace(_)) => {
                let contexts = self.trust.keyring().contexts();
                own.iter()
                    .filter(|ns| {
                        contexts.iter().filter(|c| c.namespace() == *ns).any(|c| {
                            c.relays().iter().any(|r| {
                                peer.device.as_ref() == Some(&r.device)
                                    || (peer.key.is_some() && peer.key == r.key.map(KeyFingerprint))
                            })
                        })
                    })
                    .cloned()
                    .collect()
            }
            Some(RelaySource::User) => own.to_vec(),
            None => Vec::new(),
        }
    }

    /// The namespaces a link path to the relay `peer` routes: the ones it
    /// counts for ([`Self::relay_namespaces_of`] over the namespaces this
    /// device holds a certificate in), then each namespace this device
    /// follows, whoever added the relay.
    pub(crate) fn relay_routed_namespaces(&self, peer: &PeerSpec) -> Vec<Name> {
        let mut routed = self.relay_namespaces_of(peer, &self.own_namespaces());
        if peer.relay_use.is_some() {
            for ns in self.followed_namespaces() {
                if !routed.contains(&ns) {
                    routed.push(ns);
                }
            }
        }
        routed
    }

    /// The space groups this device tells the peer `peer` in its hello, when
    /// it uses it as a relay that routes what it follows over its link (a
    /// relay with `routes` of its own routes those and no more): the groups
    /// the host gave [`Links::set_followed_groups`], sorted, those of this
    /// device's own namespaces first (an older relay takes only the first
    /// ones; an empty list when it follows none: the relay is still told so). `None` for a peer
    /// that is no such relay: it is told nothing. The holding of a trust
    /// context tells nothing here: a namespace names every space of it, and
    /// the relay is told only the spaces the host says this device follows.
    pub(crate) fn told_follows(&self, peer: &PeerSpec) -> Option<Vec<Name>> {
        if peer.relay_use.is_none() || peer.routes.is_some() {
            return None;
        }
        let mut groups = self.followed_groups.lock().clone();
        let own = self.own_namespaces();
        groups.sort_by_key(|g| !own.iter().any(|ns| g.has_prefix(ns)));
        Some(groups)
    }
}

/// Why a relay, told that this device follows `told`, does not route all of
/// it, by the `caps` of its hello; `None` when it does.
pub(crate) fn routes_too_few(told: &[Name], caps: u8) -> Option<String> {
    let more = told.len().checked_sub(GROUPS_BEFORE).filter(|n| *n > 0)?;
    (caps & ROUTES_MANY_GROUPS == 0).then(|| {
        format!(
            "this relay runs an older version, which routes {GROUPS_BEFORE} collections to a \
             device: {more} of those kept here get nothing over it; update the relay"
        )
    })
}

/// Why [`Links::set_followed_groups`] refused a set of groups: nothing was
/// changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FollowedGroupsError {
    /// A name is no space group (`<owner>/32=sync/<space>`): a namespace, or
    /// the owner's whole group, would have the relay route more than the
    /// space.
    NotAGroup {
        /// The name given.
        group: Name,
        /// What it lacks.
        why: String,
    },
    /// More distinct groups than a hello names.
    TooMany {
        /// How many distinct groups were given.
        given: usize,
    },
    /// Longer names than a hello has room for.
    TooLong {
        /// The octets of all their names.
        octets: usize,
    },
}

impl std::fmt::Display for FollowedGroupsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAGroup { why, .. } => write!(
                f,
                "not a followed space group: {why}; give each followed space's own group, \
                 <owner>/32=sync/<space>"
            ),
            Self::TooMany { given } => write!(
                f,
                "{given} distinct space groups followed, and a link tells a relay at most \
                 {FOLLOWED_GROUPS_MAX}: unfollow a space or follow fewer at once"
            ),
            Self::TooLong { octets } => write!(
                f,
                "the names of the space groups followed take {octets} bytes, and a link tells a \
                 relay at most {FOLLOWED_OCTETS_MAX}: unfollow a space, or use shorter names"
            ),
        }
    }
}

impl std::error::Error for FollowedGroupsError {}

impl Links {
    /// The host says which spaces this device follows, as their **exact
    /// groups**: `<owner>/32=sync/<space>` for each ([`check_followed_group`],
    /// with the data layer's `ndn_heap::wire::sync_group_of` of the space's
    /// name; this crate knows no spaces). It replaces the set given before. A
    /// relay this device uses is told these in its hello and routes exactly
    /// these groups over the link, so another space of the same owner is not
    /// routed to this device, and the relay learns of no space the device
    /// does not follow. A relay whose link was told another set is linked
    /// again to be told this one ([`Links::followed_changed`]), so call it at
    /// every change of the spaces followed, with the whole set; with an empty
    /// set the device follows none.
    ///
    /// All or nothing: a name that is no space group (a namespace, or an
    /// owner's whole group `<owner>/32=sync`, which every space of the owner
    /// lies under), more than [`FOLLOWED_GROUPS_MAX`] distinct groups or
    /// names of more than [`FOLLOWED_OCTETS_MAX`] in all is refused, saying
    /// why, and the set stays as it was.
    ///
    /// [`check_followed_group`]: ndn_face_quic::check_followed_group
    pub fn set_followed_groups(
        &self,
        groups: impl IntoIterator<Item = Name>,
    ) -> Result<(), FollowedGroupsError> {
        let mut set = std::collections::BTreeSet::new();
        for group in groups {
            if let Err(why) = ndn_face_quic::check_followed_group(&group) {
                return Err(FollowedGroupsError::NotAGroup { group, why });
            }
            set.insert(group);
        }
        if set.len() > FOLLOWED_GROUPS_MAX {
            return Err(FollowedGroupsError::TooMany { given: set.len() });
        }
        let octets = set.iter().map(|g| g.encode_to_tlv().len()).sum();
        if octets > FOLLOWED_OCTETS_MAX {
            return Err(FollowedGroupsError::TooLong { octets });
        }
        let set: Vec<Name> = set.into_iter().collect();
        let changed = {
            let mut held = self.followed_groups.lock();
            std::mem::replace(&mut *held, set) != *held
        };
        if changed {
            self.followed_changed();
        }
        Ok(())
    }

    /// The space groups the host says this device follows now, sorted
    /// ([`Links::set_followed_groups`]).
    pub fn followed_groups(&self) -> Vec<Name> {
        self.followed_groups.lock().clone()
    }
}
