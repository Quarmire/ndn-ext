//! The introductions half of [`LinkHints`] (feature `introductions`; ndn-rs
//! invite.md §8.2): serve a device's `ndn_invite::Surface`, install the
//! grants and departure marks of its invitations, register its departure
//! sink and follow the spaces it joined. A child module of `hints`, so it
//! reaches the hints' links as the pairing half does.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ndn_face_quic::KeyFingerprint;
use ndn_heap::Timestamp;
use ndn_invite::{InviteError, Invites, JoinedFolder, Role, Surface};
use ndn_packet::Name;

use super::{LINKS_GONE, LinkHints};
use crate::departures::{Departure, DepartureSink, DepartureTaking, NotTaken};
use crate::grants::{Grant, GrantRole};
use crate::introduce::Introductions;
use crate::joined::JoinedRoutes;
use crate::links::Links;

impl Introductions for Surface {
    fn open(&self) -> bool {
        Surface::open(self)
    }

    fn carries(&self, name: &Name) -> bool {
        Surface::carries(self, name)
    }

    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        Surface::grant_carries(self, folder, name)
    }

    fn departure_carries(&self, record: &Name, name: &Name) -> bool {
        Surface::departure_carries(self, record, name)
    }

    fn writer_namespaces(&self, folder: &Name) -> Vec<Name> {
        Surface::writer_namespaces(self, folder)
    }

    fn sync_group(&self, folder: &Name) -> Option<Name> {
        ndn_heap::wire::sync_group_of(folder)
    }

    fn held_original(&self, name: &Name) -> Option<Name> {
        ndn_heap::wire::parse_held_name(name).map(|(_, original)| original)
    }
}

impl DepartureSink for Surface {
    fn departure<'a>(
        &'a self,
        from: &'a Name,
        folder: &'a Name,
        record: &'a Name,
    ) -> DepartureTaking<'a> {
        Box::pin(async move {
            self.take_departure(from, folder, record)
                .await
                .map_err(|e| {
                    // What `NotReady` and `Unavailable` say to do: ask again.
                    if e.retry() {
                        NotTaken::not_yet(e.to_string())
                    } else {
                        NotTaken::refused(e.to_string())
                    }
                })
        })
    }
}

impl LinkHints {
    /// The links for something that only changes their state: where they are gone, nothing is
    /// installed and it says so.
    fn links_to(&self, what: &str) -> Option<Arc<Links>> {
        let links = self.links();
        if links.is_none() {
            tracing::warn!("{what} was not installed: {LINKS_GONE}");
        }
        links
    }

    /// The inviter's half: take introduction links for the device's
    /// introductions (its offer fetches and asks), from devices this one
    /// does not know, while one of its offers is open and carrying only what
    /// the [`surface`](Invites::surface) of its invitations carries; and
    /// install the grants and departure marks in force
    /// ([`Invites::grants`], [`Invites::departures`]), so a person this
    /// device admitted before a restart links again with no list kept here.
    /// Call it once, on the device that makes offers, and forward its
    /// host's [`grant`](ndn_invite::Host::grant),
    /// [`revoke_grant`](ndn_invite::Host::revoke_grant) and
    /// [`departure`](ndn_invite::Host::departure) to [`LinkHints::grant`],
    /// [`LinkHints::revoke_grant`] and [`LinkHints::depart`]: the
    /// invitations are the single source of grants, and ndn-link keeps none
    /// of its own across restarts.
    ///
    /// It is also the joiner's half: the spaces this device joined
    /// ([`Invites::joined_folders`]) are given to the links now
    /// ([`Links::set_joined_routes`]), and again at every change the
    /// invitations signal ([`Invites::joined_changes`]), by **one** task that
    /// ends when the invitations are gone or the links stop. A second call
    /// stops the task the first started and starts its own: there is never
    /// more than one for these links, so calling it twice does not follow the
    /// device twice. The host has no route to make.
    ///
    /// **Who holds whom.** The links hold the *surface* of the invitations
    /// ([`Invites::surface`]), which holds the invitations' state weakly: the links never keep
    /// the invitations, and so the node, alive, and a surface whose invitations are gone
    /// answers as a device with no offer open and none carried (no introduction link is taken).
    /// The invitations hold their host strongly, the host holds these hints, and the hints hold
    /// the links weakly ([`LinkHints`]): so the chain from the invitations to the links is
    /// one way, and nothing leads back from the links to the invitations, the host or the node.
    /// Dropping the invitations and the node, in either order, lets the host go, and the links
    /// go when their owner drops them. If the links are gone already, `serve` installs
    /// nothing and says so at `warn`.
    pub fn serve(&self, invites: &Invites) {
        let Some(links) = self.links_to("the surface of the invitations") else {
            return;
        };
        let surface = invites.surface();
        links.set_introductions(Arc::new(surface.clone()));
        links.set_departure_sink(Arc::new(surface.clone()));
        for departure in invites.departures() {
            self.depart(&departure);
        }
        for grant in invites.grants() {
            self.grant(&grant);
        }
        Self::follow_joined(&links, surface);
    }

    /// Give the links the joined folders of `surface` now and at every change
    /// of its `joined_changes`, by one task for these links: the one a former
    /// call started is stopped, and the task ends when the device is gone.
    fn follow_joined(links: &Arc<Links>, surface: Surface) {
        let stop = {
            let mut running = links.joined_follow.lock();
            if let Some(former) = running.take() {
                former.cancel();
            }
            let stop = links.cancel_token().child_token();
            *running = Some(stop.clone());
            stop
        };
        // Subscribed before the first read: a change between the two is seen
        // as one more, which changes nothing.
        let mut changes = surface.joined_changes();
        set_joined(links, &surface);
        let tasks = links.tasks.clone();
        let links = Arc::downgrade(links);
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    changed = changes.changed() => {
                        // The device dropped its end: it is gone.
                        if changed.is_err() {
                            break;
                        }
                        let Some(links) = links.upgrade() else { break };
                        set_joined(&links, &surface);
                    }
                }
            }
        });
    }

    /// An offer of the device admitted a person (or a held record changed
    /// the role it admits them in): this device links with its key as a
    /// person of the grant's namespaces, in the folder's scope and the
    /// role's, until it ends ([`Links::grant`]); the grant is one entry of
    /// the key's set, the entry of its folder. Forward
    /// [`Host::grant`](ndn_invite::Host::grant) here.
    pub fn grant(&self, grant: &ndn_invite::Grant) {
        if let Some(links) = self.links_to("a grant") {
            links.grant(link_grant(grant));
        }
    }

    /// The grant of `key` for `folder` ended before its time (a held members
    /// record leaves the person out of that folder): the links the key's
    /// entries admitted close when this was the last entry
    /// ([`Links::revoke_grant`]), or narrow to the departure when
    /// [`LinkHints::depart`] was told of this folder first. Forward
    /// [`Host::revoke_grant`](ndn_invite::Host::revoke_grant)
    /// here. It is **in memory only**: the invitations call it before they
    /// record the end durably, themselves. A host that ends a grant of its
    /// own accord (a person who stays a member) calls
    /// [`LinkHints::end_grant_in`] or
    /// [`LinkHints::end_grant`], which also make it durable, so that a
    /// restart does not bring it back. With the links gone there is no link to close and
    /// nothing is done.
    pub fn revoke_grant(&self, key: &[u8; 32], folder: &Name) {
        if let Some(links) = self.links() {
            links.revoke_grant(&KeyFingerprint(*key), folder);
        }
    }

    /// A held members record left the person out of a folder: the departure
    /// mark ([`Links::depart`]) that makes the link narrow to the record, or
    /// admit a returning device on a narrow link for it. Forward
    /// [`Host::departure`](ndn_invite::Host::departure)
    /// here; the invitations call it before
    /// [`revoke_grant`](LinkHints::revoke_grant) for the same end.
    pub fn depart(&self, departure: &ndn_invite::Departure) {
        if let Some(links) = self.links_to("a departure mark") {
            links.depart(link_departure(departure));
        }
    }

    /// The host ends every grant of `key` for good: the links they alone
    /// admitted close now ([`Links::revoke_grants`], in memory, first), then
    /// the invitations record the end ([`Invites::end_grant`]) behind their
    /// store's flush. No departure is told: the person was not let go by a
    /// record. The person stays a member of the spaces, which a members entry
    /// changes, not this. `Ok(true)` when a grant was in force in either
    /// layer.
    ///
    /// `invites` is the one given to [`LinkHints::serve`]; it is a parameter
    /// and not kept here because the invitations' host holds these hints.
    ///
    /// # Errors
    /// [`InviteError::Local`] when the device stopped before the end was
    /// durable: the links are closed already, call it again once the device
    /// runs.
    pub async fn end_grant(&self, invites: &Invites, key: &[u8; 32]) -> Result<bool, InviteError> {
        let linked = self
            .links()
            .is_some_and(|links| links.revoke_grants(&KeyFingerprint(*key)));
        let recorded = invites.end_grant(key).await?;
        Ok(linked || recorded)
    }

    /// The host ends the grant of `key` for `folder` only, for good
    /// ([`Links::revoke_grant`], then [`Invites::end_grant_in`]): the key's
    /// other entries stand, and the links close only when this was the last.
    /// `Ok(true)` when an entry was in force in either layer.
    ///
    /// # Errors
    /// As [`LinkHints::end_grant`].
    pub async fn end_grant_in(
        &self,
        invites: &Invites,
        key: &[u8; 32],
        folder: &Name,
    ) -> Result<bool, InviteError> {
        let linked = self
            .links()
            .is_some_and(|links| links.revoke_grant(&KeyFingerprint(*key), folder));
        let recorded = invites.end_grant_in(key, folder).await?;
        Ok(linked || recorded)
    }

    /// The host renews the grant of `key` (`until`: a later date, or `None`
    /// for no date): the invitations record it durably
    /// ([`Invites::renew_grant`], only while the space's members still admit
    /// the person), then this device's links hold it as it now stands
    /// ([`LinkHints::grant`]), so a restart keeps it. Returns the grant as it
    /// stands, `None` when no grant of `key` is live or no members entry
    /// admits the person.
    ///
    /// # Errors
    /// [`InviteError::BadRequest`] for a date not after the device's clock,
    /// [`InviteError::Local`] when the device stopped before the change was
    /// durable.
    pub async fn renew_grant(
        &self,
        invites: &Invites,
        key: &[u8; 32],
        until: Option<Timestamp>,
    ) -> Result<Option<ndn_invite::Grant>, InviteError> {
        let renewed = invites.renew_grant(key, until).await?;
        if let Some(grant) = &renewed {
            self.grant(grant);
        }
        Ok(renewed)
    }
}

/// `ms` milliseconds after the Unix epoch, `None` where the platform's clock
/// cannot count that far (a date a store holds is not trusted to fit).
fn epoch_plus(ms: u64) -> Option<SystemTime> {
    add_ms(UNIX_EPOCH, ms)
}

fn add_ms(base: SystemTime, ms: u64) -> Option<SystemTime> {
    base.checked_add(Duration::from_millis(ms))
}

/// The joined spaces `surface` lists now, given to `links` as routes, and
/// said at info with the spaces and prefixes.
fn set_joined(links: &Links, surface: &Surface) {
    let folders = surface.joined_folders();
    tracing::info!(
        target: "face.quic",
        folders = ?folders.iter().map(|f| format!(
            "{} (inviter {}): {}",
            f.folder,
            KeyFingerprint(f.inviter),
            f.writers.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ")
        )).collect::<Vec<_>>(),
        "the folders this device joined changed: the writers' namespaces are routed over each inviter's link"
    );
    links.set_joined_routes(joined_routes(&folders));
}

/// The invitations' joined spaces as ndn-link routes them: the inviter's
/// digest is its link key (a host whose link key is not its device key calls
/// [`Links::set_joined_routes`] with its own mapping), the owner and the
/// writers' namespaces as the device derived them.
fn joined_routes(folders: &[JoinedFolder]) -> Vec<JoinedRoutes> {
    folders
        .iter()
        .map(|f| JoinedRoutes {
            inviter: KeyFingerprint(f.inviter),
            owner: f.owner.clone(),
            namespaces: f.writers.clone(),
            push: f.role == Role::Writer,
        })
        .collect()
}

/// The invitations' grant as ndn-link holds it. A date no platform clock can
/// count to is a date long past for the grant's purposes: the grant is made
/// already over, never trusted to be unending and never a panic.
fn link_grant(grant: &ndn_invite::Grant) -> Grant {
    let until = grant
        .until
        .map(|Timestamp(ms)| epoch_plus(ms).unwrap_or(UNIX_EPOCH));
    Grant {
        key: KeyFingerprint(grant.key),
        namespaces: grant.namespaces.clone(),
        folder: grant.folder.clone(),
        role: match grant.role {
            Role::Reader => GrantRole::Reader,
            Role::Writer => GrantRole::Writer,
        },
        until,
    }
}

/// The invitations' departure mark as ndn-link holds it. A date no platform
/// clock can count to is a date long past: the mark is already over.
fn link_departure(departure: &ndn_invite::Departure) -> Departure {
    let Timestamp(until) = departure.until;
    Departure {
        key: KeyFingerprint(departure.key),
        namespaces: departure.namespaces.clone(),
        folder: departure.folder.clone(),
        record: departure.record.clone(),
        until: epoch_plus(until).unwrap_or(UNIX_EPOCH),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The latest instant the platform's clock holds: a date past it cannot
    /// be added to without overflow.
    fn latest() -> SystemTime {
        let mut t = UNIX_EPOCH;
        for step in [1u64 << 62, 1 << 40, 1 << 20, 1 << 10, 1] {
            while let Some(next) = t.checked_add(Duration::from_secs(step)) {
                t = next;
            }
        }
        t
    }

    #[test]
    fn a_date_the_clock_cannot_count_is_not_added_to_and_makes_a_grant_already_over() {
        // No panic, and a result that says so, where the sum overflows.
        assert_eq!(add_ms(latest(), 5_000), None);
        assert_eq!(
            add_ms(UNIX_EPOCH, 1_500),
            Some(UNIX_EPOCH + Duration::from_millis(1_500))
        );

        // A grant the invitations made with a date: the link layer's `until`
        // is that instant; with none, none.
        let make = |until| ndn_invite::Grant {
            key: [7; 32],
            namespaces: vec!["/bob".parse().unwrap()],
            folder: "/alice/32=data/notebook".parse().unwrap(),
            role: Role::Reader,
            until,
        };
        let dated = link_grant(&make(Some(Timestamp(2_000))));
        assert_eq!(dated.until, Some(UNIX_EPOCH + Duration::from_millis(2_000)));
        assert_eq!(dated.role, GrantRole::Reader);
        assert_eq!(dated.folder, "/alice/32=data/notebook".parse().unwrap());
        assert_eq!(link_grant(&make(None)).until, None);
    }
}
