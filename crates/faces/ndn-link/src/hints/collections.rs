//! The collections half of [`LinkHints`] (feature `collections`; ndn-rs
//! join.md §6): serve what a device's codes and joins let its links carry
//! (`ndn_surface::Surfaced`), hold the grants and departures that come of
//! them, and follow the paths of its collections. The codes and joins may be
//! another process's: then it is an `ndn_surface::Table`. No data layer under
//! it.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ndn_face_quic::KeyFingerprint;
use ndn_packet::Name;
use ndn_refusal::NextStep;
use ndn_surface::{Entry, Surfaced};

use super::{LINKS_GONE, LinkHints};
use crate::departures::{Departure, DepartureSink, DepartureTaking, NotTaken};
use crate::grants::{Grant, GrantRole};
use crate::introduce::Introductions;
use crate::joined::{CollectionPaths, InviterPaths};
use crate::links::Links;
use crate::rights::Lacking;

/// The surface of a device's collections, as the links ask it.
#[derive(Clone)]
struct Collections(Arc<dyn Surfaced>);

impl Introductions for Collections {
    fn narrows_dialled(&self) -> bool {
        true
    }

    fn open(&self) -> bool {
        self.0.open()
    }

    fn carries(&self, name: &Name) -> bool {
        self.0.carries(name)
    }

    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        self.0.grant_carries(folder, name)
    }

    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        self.0.peer_may_ask(folder, name)
    }

    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        self.0.peer_may_answer(folder, person, name)
    }

    fn departure_carries(&self, record: &Name, name: &Name) -> bool {
        self.0.departure_carries(record, name)
    }

    fn sync_group(&self, folder: &Name) -> Option<Name> {
        self.0.collection(folder).map(|c| c.group)
    }

    fn shared_with(&self, person: &Name) -> Arc<[ndn_surface::Shared]> {
        self.0.shared_with(person)
    }
}

impl DepartureSink for Collections {
    fn departure<'a>(
        &'a self,
        from: &'a Name,
        folder: &'a Name,
        record: &'a Name,
    ) -> DepartureTaking<'a> {
        Box::pin(async move {
            let taken = self.0.take_departure(from, folder, record).await;
            taken.map_err(|e| match e.reason.next() {
                NextStep::RetryLater => NotTaken::not_yet(e.why),
                _ => NotTaken::refused(e.why),
            })
        })
    }
}

impl LinkHints {
    /// Give the links what this device's collections let them carry:
    /// strangers are taken while a code tells them something, each link
    /// carries what its collections need, and the paths of the collections are
    /// laid now and at every change, by one task that ends when the surface is
    /// gone or the links stop.
    ///
    /// The grants and departures of the codes and joins are given to
    /// [`collection_entry`](Self::collection_entry) from their start on. A
    /// link made before this call carries nothing of a collection until it.
    /// Call it again for another surface over the same links.
    pub fn serve_collections(&self, surface: Arc<dyn Surfaced>) {
        let Some(links) = self.links() else {
            tracing::warn!("the surface of the collections was not installed: {LINKS_GONE}");
            return;
        };
        let served = Arc::new(Collections(Arc::clone(&surface)));
        links.set_introductions(Arc::clone(&served) as _);
        links.departures.set_collections_sink(served);
        links.route_grants();
        follow(&links, surface);
    }

    /// Say that [`serve_collections`](Self::serve_collections) will be called:
    /// until then, too, a link to another person's device that this one dials
    /// again carries nothing. Call it before
    /// [`Links::remember`](crate::Links::remember), which dials at once.
    pub fn expect_joins(&self) {
        if let Some(links) = self.links() {
            links.introductions.expect_joins();
        }
    }

    /// Hold what a device's codes and joins say of one key and one collection:
    /// `ndn_join::Host`'s `grant`, `revoke_grant` and `departure`, or what
    /// `ndn_surface::Table::apply` returns, in that order.
    pub fn collection_entry(&self, entry: &Entry) {
        let Some(links) = self.links() else {
            return;
        };
        match entry {
            // A person let in by this device, or the inviter of this one.
            Entry::Grant(g) => {
                links.grant(Grant {
                    key: KeyFingerprint(g.key),
                    namespaces: vec![g.person.clone()],
                    folder: g.folder.clone(),
                    role: if g.write {
                        GrantRole::Writer
                    } else {
                        GrantRole::Reader
                    },
                    until: None,
                });
            }
            Entry::Revoke { key, folder } => revoke(&links, KeyFingerprint(*key), folder),
            // The policy version that lets a person go, for their device to be
            // told of.
            Entry::Departure(d) => links.depart(Departure {
                key: KeyFingerprint(d.key),
                namespaces: vec![d.person.clone()],
                folder: d.folder.clone(),
                record: d.version.clone(),
                // A date the clock can't count to is over.
                until: UNIX_EPOCH
                    .checked_add(Duration::from_millis(d.until_ms))
                    .unwrap_or(SystemTime::UNIX_EPOCH),
            }),
        }
    }
}

/// A device whose key has no other entry is forgotten: this one ends the link
/// it dialled to it, unless that is still to tell the person that they were
/// let go, and dials it no more.
fn revoke(links: &Arc<Links>, key: KeyFingerprint, folder: &Name) {
    let now = SystemTime::now();
    let who = links.who_has(&key);
    links.revoke_grant(&key, folder);
    // What their person shares counts too, and this one no more, whoever is told first.
    let rights = links.rights(who.clone()).now();
    if rights.iter().any(|g| g.folder != *folder) {
        return;
    }
    if !links.departures.has_mark(&who, folder, now) {
        links.undial_by_key(
            key,
            "this person is in no collection by your device any more; a new code links the two \
             again",
        );
    }
    links.forget_soon(key);
}

/// Lay the paths of `surface` over `links` now and at each change. The task a
/// former call started is stopped.
fn follow(links: &Arc<Links>, surface: Arc<dyn Surfaced>) {
    let stop = links.cancel_token().child_token();
    if let Some(former) = links.joined_follow.lock().replace(stop.clone()) {
        former.cancel();
    }
    // Before the first look: a change between the two is seen once more.
    let mut changes = surface.changes();
    lay(links, &*surface);
    let mut lacking = Lacking::new();
    let mut again = links.rights_changed(&mut lacking);
    let tasks = links.tasks.clone();
    let links = Arc::downgrade(links);
    tasks.spawn(async move {
        loop {
            let timer = async {
                match again {
                    Some(within) => tokio::time::sleep(within).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                changed = changes.changed() => if changed.is_err() {
                    return;
                },
                () = timer => {}
            }
            let Some(links) = links.upgrade() else {
                return;
            };
            lay(&links, &*surface);
            again = links.rights_changed(&mut lacking);
        }
    });
}

fn lay(links: &Links, surface: &dyn Surfaced) {
    let routes = surface.routes();
    links.set_collection_paths(CollectionPaths {
        joined: (routes.joined.into_iter())
            .map(|r| InviterPaths {
                owner: r.owner,
                owned: r.owned,
                persons: r.persons,
            })
            .collect(),
        own: surface.person().map(|me| (me, routes.own)),
    });
}
