//! What a device of another person may link for: the entries of its key
//! ([`Grants`]), and what its person shares with this device's
//! (`ndn-rs/docs/specs/ndn-link.md` §8.7 rule 23; join.md §6).
//!
//! The second kind goes by person: one device of theirs was let in by a code,
//! and the others have the same right. It is derived whenever it is asked for,
//! at each packet too, and stored nowhere, so nobody has to end it.

#[cfg(feature = "collections")]
use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;
#[cfg(feature = "collections")]
use std::time::{Duration, Instant};

use ndn_cert::roles::Role;
#[cfg(feature = "collections")]
use ndn_face_quic::CloseReason;
use ndn_face_quic::KeyFingerprint;
#[cfg(feature = "collections")]
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
#[cfg(feature = "collections")]
use parking_lot::Mutex;

use crate::admission::Identity;
#[cfg(feature = "collections")]
use crate::grants::folder_namespace;
use crate::grants::{Grant, Grants};
use crate::introduce::Introductions;
#[cfg(feature = "collections")]
use crate::links::Links;
#[cfg(feature = "collections")]
use crate::policy::{PERSON_LINK_IDLE, PERSON_LINKS_MAX, SHARE_GRACE};
#[cfg(feature = "collections")]
use crate::table::PersonsLink;

/// Whom a link reaches: a key, and the persons its holder proved to be a
/// device of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Who {
    pub(crate) key: KeyFingerprint,
    /// Of an admin's or member's device alone: a guest's and a relay's have no
    /// part in what the person shares.
    pub(crate) persons: Arc<[Name]>,
}

impl Who {
    pub(crate) fn new(key: KeyFingerprint, persons: impl IntoIterator<Item = Name>) -> Self {
        Self {
            key,
            persons: persons.into_iter().collect(),
        }
    }

    /// The holder of `key`, who proved `identities`: those that hold in a
    /// namespace held here count.
    pub(crate) fn of<'a>(
        key: KeyFingerprint,
        identities: impl IntoIterator<Item = &'a Identity>,
    ) -> Self {
        let persons = identities
            .into_iter()
            .filter(|id| id.served.is_none() && matches!(id.role, Role::Admin | Role::Member));
        Self::new(key, persons.map(|id| id.namespace.clone()))
    }
}

/// What `who` may link for, as it is whenever it is asked.
#[derive(Clone)]
pub(crate) struct Rights {
    who: Who,
    grants: Grants,
    #[cfg(feature = "collections")]
    surface: Option<Arc<dyn Introductions>>,
    #[cfg(feature = "collections")]
    made: Arc<Mutex<Made>>,
}

/// The last answer, and what it was made of.
#[cfg(feature = "collections")]
#[derive(Default)]
struct Made {
    own: Arc<[Grant]>,
    shared: Vec<Arc<[ndn_surface::Shared]>>,
    all: Arc<[Grant]>,
}

impl Rights {
    pub(crate) fn new(who: Who, grants: &Grants, surface: Option<Arc<dyn Introductions>>) -> Self {
        #[cfg(not(feature = "collections"))]
        let _ = surface;
        Self {
            who,
            grants: grants.clone(),
            #[cfg(feature = "collections")]
            surface,
            #[cfg(feature = "collections")]
            made: Arc::default(),
        }
    }

    /// The entries in force: the key's own, sorted by folder, then those of its
    /// persons for the collections it has none of its own for.
    pub(crate) fn now(&self) -> Arc<[Grant]> {
        let own = self.grants.live_entries(&self.who.key, SystemTime::now());
        #[cfg(feature = "collections")]
        return self.with_shared(own);
        #[cfg(not(feature = "collections"))]
        own
    }

    pub(crate) fn none(&self) -> bool {
        self.now().is_empty()
    }

    #[cfg(feature = "collections")]
    fn with_shared(&self, own: Arc<[Grant]>) -> Arc<[Grant]> {
        let Some(surface) = &self.surface else {
            return own;
        };
        let shared = || (self.who.persons.iter()).map(|p| surface.shared_with(p));
        let mut made = self.made.lock();
        let same = (Arc::ptr_eq(&made.own, &own) || (made.own.is_empty() && own.is_empty()))
            && made.shared.len() == self.who.persons.len()
            && (made.shared.iter().zip(shared())).all(|(a, b)| Arc::ptr_eq(a, &b));
        if !same {
            made.shared = shared().collect();
            let mut all = own.to_vec();
            for (person, of) in self.who.persons.iter().zip(&made.shared) {
                for s in of.iter() {
                    if !all.iter().any(|g| g.folder == s.folder) {
                        all.push(Grant::shared(self.who.key, person, s));
                    }
                }
            }
            made.all = match all.len() == own.len() {
                true => Arc::clone(&own),
                false => all.into(),
            };
            made.own = own;
        }
        Arc::clone(&made.all)
    }
}

/// The links whose persons share nothing now: since when, or `None` once they
/// were told that they were let go.
#[cfg(feature = "collections")]
pub(crate) type Lacking = HashMap<KeyFingerprint, Option<Instant>>;

#[cfg(feature = "collections")]
impl Links {
    /// The holder of `key`, linked or remembered.
    pub(crate) fn who_has(&self, key: &KeyFingerprint) -> Who {
        let who = self.table.who(key);
        if !who.persons.is_empty() {
            return who;
        }
        let device = self.remembered_device(key);
        let person = device.and_then(|d| self.judge().person_of(&d));
        Who::new(*key, person)
    }

    /// Whether `person` owns a collection that this device's is in.
    pub(crate) fn shares_their_own(&self, person: &Name) -> bool {
        let shared = self.introductions.shared_with(person);
        (shared.iter()).any(|s| folder_namespace(&s.folder).as_ref() == Some(person))
    }

    /// Who shares what may have changed: each link gets the routes it has now,
    /// and one with nothing left to carry ends, at once if it can be told by
    /// which version its person was let go, else after [`SHARE_GRACE`]. When to
    /// look again, if a link is to end then.
    pub(crate) fn rights_changed(&self, lacking: &mut Lacking) -> Option<Duration> {
        let now = Instant::now();
        let own = self.shown_namespaces();
        let mut still = Lacking::new();
        let mut next: Option<Duration> = None;
        for link in self.table.persons_links() {
            let key = link.who.key;
            // One of this person's own, or one the host listed.
            if link.who.persons.iter().any(|p| own.contains(p)) || !self.rests_on_shares(&link) {
                continue;
            }
            if !self.rights(link.who.clone()).none() {
                self.route_grant_groups(&key);
                continue;
            }
            let since = match lacking.get(&key) {
                Some(None) => {
                    still.insert(key, None);
                    continue;
                }
                since => since.copied().flatten().unwrap_or(now),
            };
            let told = !self
                .departures
                .marks_of(&link.who, SystemTime::now())
                .is_empty();
            if told || now.duration_since(since) >= SHARE_GRACE {
                self.end_share(&link);
                still.insert(key, None);
            } else {
                still.insert(key, Some(since));
                let left = SHARE_GRACE - now.duration_since(since);
                next = Some(next.map_or(left, |n| n.min(left)));
            }
        }
        *lacking = still;
        // One that may be dialled now, or no more.
        self.look_at_all_again();
        next
    }

    /// Whether `link` was let in for what its person shares, or dialled by a
    /// code or the memory. Those forget their entry before the link has ended,
    /// the host never does: one whose entry is gone was theirs.
    fn rests_on_shares(&self, link: &PersonsLink) -> bool {
        let dialled = || (link.peer).is_some_and(|id| !self.is_hosts(id));
        link.grant.is_some() || (self.introductions.narrows_dialled() && dialled())
    }

    fn end_share(&self, link: &PersonsLink) {
        match &link.grant {
            Some(by) => self.share_ended(by),
            None => {
                let why = "this person shares nothing with your device's any more; a new code \
                           links the two again";
                if let Some(id) = link.peer {
                    self.drop_peer(id, why);
                    self.forget_dialled(id);
                }
            }
        }
    }

    /// Another device of `who`'s person links for what they share: at most
    /// [`PERSON_LINKS_MAX`] do at once. An error: none of them has been idle
    /// long enough to give its place.
    pub(crate) fn make_room(&self, who: &Who) -> Result<(), LinkDetail> {
        let mut same = self.table.persons_links();
        same.retain(|l| {
            let shares = l.who.persons.iter().any(|p| who.persons.contains(p));
            l.grant.is_some() && l.who.key != who.key && shares
        });
        if same.len() < PERSON_LINKS_MAX {
            return Ok(());
        }
        let idle = (same.iter()).map(|l| (l.handle.scope_idle_for().unwrap_or_default(), l));
        let longest = idle.max_by_key(|(idle, _)| *idle);
        let (_, l) = longest
            .filter(|(idle, _)| *idle >= PERSON_LINK_IDLE)
            .ok_or_else(|| {
                let why = format!(
                    "{PERSON_LINKS_MAX} devices of yours are linked here, the most at once for \
                     one person, and none has been idle for {} s",
                    PERSON_LINK_IDLE.as_secs()
                );
                LinkDetail::new(code::QUOTA_NAMESPACE_LINKS, why)
            })?;
        let why = format!(
            "at most {PERSON_LINKS_MAX} devices of one person link here at once, and another of \
             yours took the place of this one, which was idle for longest"
        );
        tracing::info!(target: "face.quic", key = %l.who.key, "{why}");
        l.handle.close(CloseReason::Busy, &why);
        Ok(())
    }
}
