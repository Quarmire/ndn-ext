//! Links that are another process's than the codes and joins: a table answers them, and all it
//! hears are commands.

use std::sync::{Arc, OnceLock};

use ndn_join::{Surface, Telling};
use ndn_link::LinkHints;
use ndn_notice::{Changed, Notices};
use ndn_packet::Name;
use ndn_surface::{Entry, LinkChange, Sink, Surfaced, Table, encode};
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
    telling: Telling,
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
        Arc::new(Teller {
            table,
            joins,
            hints,
            said: Mutex::default(),
        })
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
        if let Some(change) = said.telling.entry(entry) {
            self.tell(&mut said, &[change]);
        }
    }

    /// Tell what the codes and joins say that was not told yet.
    pub fn tell_now(&self) {
        if let Some(joins) = self.joins.get() {
            let mut said = self.said.lock();
            let now = said.telling.changes(joins, &Changed::All);
            self.tell(&mut said, &now);
        }
    }

    /// Tell what `joins` say, now and at every change, until they are gone.
    pub fn follow(self: &Arc<Self>, joins: Surface, notices: &Notices) {
        self.joins.set(joins.clone()).unwrap();
        let (mut changes, mut arrivals) = (joins.changes(), notices.changes());
        let me = Arc::clone(self);
        tokio::spawn(async move {
            while joins.person().is_some() {
                me.tell_now();
                tokio::select! {
                    r = changes.changed() => if r.is_err() { break },
                    r = arrivals.changed() => if r.is_err() { break },
                }
            }
            me.table.end();
        });
    }
}
