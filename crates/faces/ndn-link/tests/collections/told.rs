//! Links that are another process's than the codes and joins: a table answers them, and all it
//! hears are commands.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use ndn_join::Surface;
use ndn_link::LinkHints;
use ndn_notice::Notices;
use ndn_object::Objects;
use ndn_packet::Name;
use ndn_policy::{Policy, PolicyId};
use ndn_surface::{
    Collection, Entry, LinkChange, Mark, Routes, Sink, Surfaced, Table, encode, mark_of,
};
use parking_lot::Mutex;

/// Tells the table of the links what the codes and joins say, and only what changed.
pub struct Teller {
    table: Arc<Table>,
    /// Whom the table asks to take a departure.
    joins: Arc<OnceLock<Surface>>,
    hints: LinkHints,
    said: Mutex<Said>,
}

#[derive(Default)]
struct Said {
    next: u64,
    collections: BTreeMap<Name, Arc<Collection>>,
    known: BTreeMap<Name, BTreeSet<Mark>>,
    routes: Routes,
    open_until: u64,
    grants: BTreeSet<([u8; 32], Name)>,
}

impl Teller {
    pub fn new(device: Name, person: Name, clock: fn() -> u64, hints: LinkHints) -> Arc<Self> {
        let joins = Arc::new(OnceLock::<Surface>::new());
        let asked = Arc::clone(&joins);
        let sink: Sink = Box::new(move |from, folder, version| {
            let joins = asked.get().expect("a collection was told of").clone();
            Box::pin(async move { joins.take_departure(from, folder, version).await })
        });
        let table = Arc::new(Table::new(device, person, clock, sink));
        hints.serve_collections(Arc::clone(&table) as _);
        let teller = Teller {
            table,
            joins,
            hints,
            said: Mutex::default(),
        };
        teller.tell(&mut teller.said.lock(), &[LinkChange::Reset]);
        Arc::new(teller)
    }

    fn tell(&self, said: &mut Said, changes: &[LinkChange]) {
        for command in encode(said.next, changes) {
            said.next += 1;
            for entry in self.table.apply(&command).unwrap() {
                self.hints.collection_entry(&entry);
            }
        }
    }

    /// What the codes and joins tell their host.
    pub fn entry(&self, entry: Entry) {
        let mut said = self.said.lock();
        match &entry {
            Entry::Grant(g) => {
                said.grants.insert((g.key, g.folder.clone()));
            }
            Entry::Revoke { key, folder } => {
                said.grants.remove(&(*key, folder.clone()));
            }
            Entry::Departure(_) => {}
        }
        self.tell(&mut said, &[LinkChange::Entry(entry)]);
    }

    /// Tell what `joins` say, now and at every change, until they are gone.
    pub fn follow(
        self: &Arc<Self>,
        joins: Surface,
        policy: &Arc<Policy>,
        objects: &Arc<Objects>,
        notices: &Notices,
    ) {
        self.joins.set(joins.clone()).unwrap();
        let (mut changes, mut arrivals) = (joins.changes(), notices.changes());
        let (policy, objects) = (Arc::downgrade(policy), Arc::downgrade(objects));
        let me = Arc::clone(self);
        tokio::spawn(async move {
            while let (Some(policy), Some(objects)) = (policy.upgrade(), objects.upgrade()) {
                me.look(&joins, &policy, &objects);
                drop((policy, objects));
                tokio::select! {
                    r = changes.changed() => if r.is_err() { break },
                    r = arrivals.changed() => if r.is_err() { break },
                }
            }
            me.table.end();
        });
    }

    fn look(&self, joins: &Surface, policy: &Policy, objects: &Objects) {
        let mut said = self.said.lock();
        let mut changes = Vec::new();
        let now: BTreeMap<Name, (PolicyId, Arc<Collection>)> = (joins.collections().into_iter())
            .map(|(p, c)| (c.folder.clone(), (p, c)))
            .collect();
        for gone in said.collections.keys().filter(|f| !now.contains_key(*f)) {
            changes.push(LinkChange::Gone(gone.clone()));
        }
        said.known.retain(|f, _| now.contains_key(f));
        for (folder, (p, c)) in &now {
            if said.collections.get(folder) != Some(c) {
                changes.push(LinkChange::Collection((**c).clone()));
            }
            // Nobody can ask before they are let in.
            if !said.grants.iter().any(|(_, f)| f == folder) {
                continue;
            }
            let of = said.known.entry(folder.clone()).or_default();
            let mut marks = Vec::new();
            for (v, _) in policy.versions(p, None) {
                let mark = mark_of(v.name()).unwrap();
                if !of.insert(mark) {
                    continue;
                }
                marks.push(mark);
                let held = objects.store().fetch(v.name()).ok().flatten();
                let payload = held.and_then(|w| ndn_object::envelope(&w).ok()?.blob);
                marks.extend(payload.map(|(_, digest)| *digest.first_chunk().unwrap()));
            }
            if !marks.is_empty() {
                let folder = folder.clone();
                changes.push(LinkChange::Known { folder, marks });
            }
        }
        said.collections = now.into_iter().map(|(f, (_, c))| (f, c)).collect();
        let (routes, open_until) = (joins.routes(), joins.open_until());
        if said.routes != routes {
            said.routes = routes.clone();
            changes.push(LinkChange::Routes(routes));
        }
        if said.open_until != open_until {
            said.open_until = open_until;
            changes.push(LinkChange::OpenUntil(open_until));
        }
        if !changes.is_empty() {
            self.tell(&mut said, &changes);
        }
    }
}
