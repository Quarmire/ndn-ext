//! Which routers' published Data is to be fetched: [`FetchTracker`] for
//! advertisements, whose numbers each neighbour announces itself, and
//! [`Hearsay`] for Prefix Data, whose numbers the members of the Prefix Sync
//! group pass on for each other.
//!
//! At most one fetch is queued per router. A failed one leaves the state
//! unapplied, so the next Sync Interest naming that router queues it again,
//! rather than waiting for the router's next change.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Once;
use std::time::{SystemTime, UNIX_EPOCH};

use ndn_engine::observability::targets as t;
use ndn_packet::Name;
use ndn_sync::{NeighborAdvance, StateEntry, SvsLocal};
use parking_lot::Mutex;
use tracing::warn;

/// A `(boot, seq)`, in the order a router goes through them.
pub(crate) type Number = (u64, u64);

/// `router`'s newest state known to `svs`.
pub(crate) fn known(svs: &SvsLocal, router: &Name) -> Option<Number> {
    svs.neighbor(router).map(|n| (n.boot, n.seq))
}

/// How far ahead of this router's clock another may have started, in seconds
/// (`ndnd/std/sync/svs.go` `onSyncData`).
const MAX_AHEAD: u64 = 86_400;

/// Refuse a state vector with a start time far ahead: it would outrank every
/// number its router reaches until then. The first is warned of: if it is
/// this router's clock that is behind, everyone is refused.
pub(crate) fn refuse_far_ahead<'a>(
    entries: impl IntoIterator<Item = &'a StateEntry>,
) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let Some(e) = entries.into_iter().find(|e| e.boot > now + MAX_AHEAD) else {
        return Ok(());
    };
    let why = format!(
        "it says {} started at {}, more than a day ahead of this router's clock ({now}): set \
         whichever clock is wrong",
        e.name, e.boot
    );
    static WARNED: Once = Once::new();
    WARNED.call_once(|| {
        warn!(
            target: t::ROUTING_DV,
            "DV refuses what a router sent: {why}. If it is this router's, DV refuses every \
             router until it is set; then restart ndn-fwd, whose own start time is wrong too. \
             This is said once"
        );
    });
    Err(why)
}

fn advance(router: &Name, (boot, seq): Number) -> NeighborAdvance {
    NeighborAdvance {
        name: router.clone(),
        boot,
        seq,
    }
}

#[derive(Default)]
pub(crate) struct FetchTracker {
    state: Mutex<FetchState>,
}

#[derive(Default)]
struct FetchState {
    /// Per router, the state whose Data was applied.
    applied: HashMap<Name, Number>,
    /// Routers with a fetch queued, each once, the first to be served first:
    /// one queued over and over does not hold up the others.
    queued: VecDeque<Name>,
}

impl FetchTracker {
    /// Queue a fetch of `router`'s newest state known to `svs`, unless it is
    /// applied or already queued. Returns the fetch to queue.
    pub(crate) fn queue(&self, svs: &SvsLocal, router: &Name) -> Option<NeighborAdvance> {
        let mut state = self.state.lock();
        let newest = known(svs, router)?;
        if state.applied.get(router) == Some(&newest) || state.queued.contains(router) {
            return None;
        }
        state.queued.push_back(router.clone());
        Some(advance(router, newest))
    }

    /// The router whose queued fetch is next.
    pub(crate) fn next(&self) -> Option<Name> {
        self.state.lock().queued.front().cloned()
    }

    /// Take `router`'s queued fetch: its newest state known to `svs`, unless
    /// that state is already applied.
    pub(crate) fn start(&self, svs: &SvsLocal, router: &Name) -> Option<NeighborAdvance> {
        let mut state = self.state.lock();
        state.queued.retain(|queued| queued != router);
        let newest = known(svs, router)?;
        (state.applied.get(router) != Some(&newest)).then(|| advance(router, newest))
    }

    /// Record that `adv`'s Data was fetched and applied.
    pub(crate) fn applied(&self, adv: &NeighborAdvance) {
        self.state
            .lock()
            .applied
            .insert(adv.name.clone(), (adv.boot, adv.seq));
    }

    /// Forget what was applied from `router`: its next Sync Interest queues
    /// a fetch even if its state did not change.
    pub(crate) fn forget(&self, router: &Name) {
        self.state.lock().applied.remove(router);
    }
}

/// What each member of the Prefix Sync group says the others are at. None of
/// it counts until the router's own Data bears it out: a member naming a
/// number a router never reaches costs one failed fetch each time it says
/// so, and keeps nobody else's word from being tried.
#[derive(Default)]
pub(crate) struct Hearsay {
    state: Mutex<HearsayState>,
}

#[derive(Default)]
struct HearsayState {
    /// Per router, what each member last said of it.
    said: HashMap<Name, HashMap<Name, Saying>>,
    queued: HashSet<Name>,
    tries: u64,
    /// Per router, the try that was its last. It outlives what is said of
    /// the router: one named anew waits its turn too.
    last: HashMap<Name, u64>,
}

struct Saying {
    number: Number,
    /// The try that took this member's word last, or the last one before it
    /// was given: a word given anew waits its turn.
    tried: u64,
    /// Not tried since the number changed.
    untried: bool,
}

impl HearsayState {
    /// What is said of `router` that is newer than what `svs` took.
    fn news<'a>(
        &'a mut self,
        svs: &SvsLocal,
        router: &Name,
    ) -> impl Iterator<Item = &'a mut Saying> + use<'a> {
        let taken = known(svs, router);
        self.said
            .get_mut(router)
            .into_iter()
            .flat_map(HashMap::values_mut)
            .filter(move |s| Some(s.number) > taken)
    }
}

impl Hearsay {
    /// Note the state vector of member `by`, in place of its previous one.
    pub(crate) fn note(&self, by: &Name, vector: &[StateEntry]) {
        let mut state = self.state.lock();
        let HearsayState {
            said,
            queued,
            tries,
            ..
        } = &mut *state;
        said.retain(|router, said| {
            if !vector.iter().any(|e| e.name == *router) {
                said.remove(by);
            }
            !said.is_empty()
        });
        queued.retain(|router| said.contains_key(router));
        for entry in vector {
            let number = (entry.boot, entry.seq);
            said.entry(entry.name.clone())
                .or_default()
                .entry(by.clone())
                .and_modify(|s| {
                    s.untried |= s.number != number;
                    s.number = number;
                })
                .or_insert(Saying {
                    number,
                    tried: *tries,
                    untried: true,
                });
        }
    }

    /// Queue a fetch for every router of which something newer than `svs`
    /// took is said, unless one is queued. Returns those routers.
    pub(crate) fn queue_all(&self, svs: &SvsLocal) -> Vec<Name> {
        let mut state = self.state.lock();
        let routers: Vec<Name> = state.said.keys().cloned().collect();
        routers
            .into_iter()
            .filter(|router| {
                state.news(svs, router).next().is_some() && state.queued.insert(router.clone())
            })
            .collect()
    }

    /// Of the routers with a fetch queued that are `reachable`, the one tried
    /// least recently, first those never tried.
    pub(crate) fn next(&self, reachable: impl Fn(&Name) -> bool) -> Option<Name> {
        let state = self.state.lock();
        state
            .queued
            .iter()
            .filter(|router| reachable(router))
            .min_by_key(|router| state.last.get(*router))
            .cloned()
    }

    /// Take `router`'s queued fetch: of what is said, the word of the member
    /// tried least recently, among those the newest.
    pub(crate) fn start(&self, svs: &SvsLocal, router: &Name) -> Option<NeighborAdvance> {
        let mut state = self.state.lock();
        state.queued.remove(router);
        state.tries += 1;
        let now = state.tries;
        state.last.insert(router.clone(), now);
        let number = state
            .news(svs, router)
            .min_by_key(|s| (s.tried, Reverse(s.number)))?
            .number;
        for said in state.news(svs, router).filter(|s| s.number == number) {
            said.tried = now;
            said.untried = false;
        }
        Some(advance(router, number))
    }

    /// A fetch of `router`'s Data failed. Whether another is queued for it
    /// now, of what somebody else said.
    pub(crate) fn queue_untried(&self, svs: &SvsLocal, router: &Name) -> bool {
        let mut state = self.state.lock();
        state.news(svs, router).any(|s| s.untried) && state.queued.insert(router.clone())
    }
}
