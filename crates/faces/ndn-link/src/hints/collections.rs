//! The collections half of [`LinkHints`] (feature `collections`; ndn-rs
//! join.md §6): serve a device's `ndn_join::Surface`, hold the grants and
//! departures of its codes and joins, and follow the paths of its
//! collections. No data layer under it.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ndn_face_quic::KeyFingerprint;
use ndn_join::{Joins, NextStep, PolicyId, Surface, folder_of};
use ndn_packet::Name;

use super::{LINKS_GONE, LinkHints};
use crate::departures::{Departure, DepartureSink, DepartureTaking, NotTaken};
use crate::grants::{Grant, GrantRole};
use crate::introduce::Introductions;
use crate::joined::{CollectionPaths, InviterPaths};
use crate::links::Links;

impl Introductions for Surface {
    fn narrows_dialled(&self) -> bool {
        true
    }
    fn open(&self) -> bool {
        Surface::open(self)
    }

    fn carries(&self, name: &Name) -> bool {
        Surface::carries(self, name)
    }

    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        Surface::grant_carries(self, folder, name)
    }

    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        Surface::peer_may_ask(self, folder, name)
    }

    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        Surface::peer_may_answer(self, folder, person, name)
    }

    fn departure_carries(&self, record: &Name, name: &Name) -> bool {
        Surface::departure_carries(self, record, name)
    }

    fn sync_group(&self, folder: &Name) -> Option<Name> {
        self.collection(folder).map(|c| ndn_join::group_of(&c.id))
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
            let taken = self.take_departure(from, folder, record).await;
            taken.map_err(|e| match e.reason.next() {
                NextStep::RetryLater => NotTaken::not_yet(e.why),
                _ => NotTaken::refused(e.why),
            })
        })
    }
}

impl LinkHints {
    /// Give the links the codes and joins of this device: strangers are taken
    /// while a code tells them something, each link carries what its
    /// collections need, and the paths of the collections are laid now and at
    /// every change, by one task that ends when the joins are gone or the
    /// links stop. The links hold the joins' surface, never the joins.
    ///
    /// The joins call their host's `grant`, `revoke_grant` and `departure`
    /// from their start on: forward them to
    /// [`grant_collection`](Self::grant_collection),
    /// [`revoke_collection`](Self::revoke_collection) and
    /// [`depart_collection`](Self::depart_collection). A link made before this
    /// call carries nothing of a collection until it. Call it again for joins
    /// opened anew over the same links.
    pub fn serve_joins(&self, joins: &Joins) {
        let Some(links) = self.links() else {
            tracing::warn!("the surface of the joins was not installed: {LINKS_GONE}");
            return;
        };
        let surface = joins.surface();
        links.set_introductions(Arc::new(surface.clone()));
        links.set_departure_sink(Arc::new(surface.clone()));
        links.route_grants();
        follow(&links, surface);
    }

    /// Say that [`serve_joins`](Self::serve_joins) will be called: until then,
    /// too, a link to another person's device that this one dials again
    /// carries nothing. Call it before
    /// [`Links::remember`](crate::Links::remember), which dials at once.
    pub fn expect_joins(&self) {
        if let Some(links) = self.links() {
            links.introductions.expect_joins();
        }
    }

    /// A person let in by this device, or the inviter of this one, may link
    /// for a collection: `ndn_join::Host::grant`.
    pub fn grant_collection(&self, g: &ndn_join::Grant) {
        if let Some(links) = self.links() {
            links.grant(Grant {
                key: KeyFingerprint(g.key),
                namespaces: vec![g.person.clone()],
                folder: folder_of(&g.collection),
                role: if g.write {
                    GrantRole::Writer
                } else {
                    GrantRole::Reader
                },
                until: None,
            });
            links.look_again(&KeyFingerprint(g.key));
        }
    }

    /// They may no more: `ndn_join::Host::revoke_grant`. A device whose key
    /// has no other entry is forgotten: this one ends the link it dialled to
    /// it, unless that is still to tell the person that they were let go, and
    /// dials it no more.
    pub fn revoke_collection(&self, key: &[u8; 32], p: &PolicyId) {
        if let Some(links) = self.links() {
            let key = KeyFingerprint(*key);
            let (folder, now) = (folder_of(p), SystemTime::now());
            links.revoke_grant(&key, &folder);
            if links.grants.has_live(&key, now) {
                return;
            }
            if !links.departures.has_mark(&key, &folder, now) {
                links.undial_by_key(
                    key,
                    "this person is in no collection by your device any more; a new code links \
                     the two again",
                );
            }
            links.forget_soon(key);
        }
    }

    /// The policy version that lets a person go, for their device to be told
    /// of: `ndn_join::Host::departure`.
    pub fn depart_collection(&self, d: &ndn_join::Departure) {
        if let Some(links) = self.links() {
            links.depart(Departure {
                key: KeyFingerprint(d.key),
                namespaces: vec![d.person.clone()],
                folder: folder_of(&d.collection),
                record: d.version.clone(),
                // A date the clock can't count to is over.
                until: UNIX_EPOCH
                    .checked_add(Duration::from_millis(d.until_ms))
                    .unwrap_or(SystemTime::UNIX_EPOCH),
            });
        }
    }
}

/// Lay the paths of `surface` over `links` now and at each change. The task a
/// former call started is stopped.
fn follow(links: &Arc<Links>, surface: Surface) {
    let stop = links.cancel_token().child_token();
    if let Some(former) = links.joined_follow.lock().replace(stop.clone()) {
        former.cancel();
    }
    // Before the first look: a change between the two is seen once more.
    let mut changes = surface.changes();
    lay(links, &surface);
    let tasks = links.tasks.clone();
    let links = Arc::downgrade(links);
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                changed = changes.changed() => if changed.is_err() {
                    return;
                },
            }
            let Some(links) = links.upgrade() else {
                return;
            };
            lay(&links, &surface);
        }
    });
}

fn lay(links: &Links, surface: &Surface) {
    let routes = surface.routes();
    links.set_collection_paths(CollectionPaths {
        joined: (routes.joined.into_iter())
            .map(|r| InviterPaths {
                inviter: KeyFingerprint(r.inviter),
                owner: r.owner,
                owned: r.owned,
                persons: r.persons,
            })
            .collect(),
        own: surface.person().map(|me| (me, routes.own)),
    });
}
