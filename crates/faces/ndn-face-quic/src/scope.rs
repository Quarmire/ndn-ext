//! A link that carries less than everything: an *enrollment link*, or a
//! link only rate-bounded (a relay serving another namespace's devices).
//!
//! A [`LinkScope`] says which kind of packet each direction carries
//! (Interests one way, their answers the other, or both) and which names;
//! the face of a scoped link drops everything else as it crosses, in both
//! directions, so the scope holds whatever the forwarder above does. It
//! judges each NDNLPv2 frame by the network packet it carries: a packet sent
//! whole, or the first fragment of a fragmented one (the name is at its
//! head) — the later fragments of a packet follow the first one's verdict,
//! and a later fragment whose first one was not seen is dropped. Frames
//! carrying no network packet (acknowledgements) pass.
//!
//! An Interest the scope drops for a name it does not carry is answered with a
//! Nack (NoRoute) at once, so the requester stops waiting: one arriving from
//! the peer is Nacked to the peer, one this side would send is Nacked back to
//! this side. An Interest it drops for a rate is answered with a Nack
//! (Congestion) at once: "dropped for rate, ask again soon", never "not
//! there". Received packets are rate-limited before they are judged — by the
//! link's own bucket of frames, then its bucket of bytes (a link bounded by
//! bandwidth), then by the bucket of the names a scope rates apart
//! ([`RatedInterests`]; those are dropped without a Nack: an exchange with a
//! gate of its own), then by a bucket it shares with other links
//! ([`SharedRate`]); acknowledgements are not. A Nack costs the link a frame
//! sent, so the Congestion Nacks of one link are bounded too
//! ([`CONGESTION_NACKS`]): past it a dropped Interest is dropped silently.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::lp::LpPacket;
use ndn_packet::nack::NackReason;

const LP_PACKET: u64 = 0x64;
const INTEREST: u64 = 0x05;
const DATA: u64 = 0x06;
const NAME: u64 = 0x07;

/// How many fragmented packets in flight a scope remembers the verdict of,
/// per direction.
const REMEMBERED_FRAGMENTED: usize = 32;
/// How often a scope logs what it dropped, at most.
const DROP_LOG_EVERY: Duration = Duration::from_secs(10);
/// The Congestion Nacks one link sends for the Interests its rates dropped:
/// `burst` at once, refilled at `per_sec`. A peer that floods gets a Nack for
/// each Interest it lost, until this bucket is empty and one per 8 ms after
/// that: its flood is never answered with a flood. An honest asker that meets
/// a rate loses a window of 32 or so, which the burst covers.
pub const CONGESTION_NACKS: RateLimit = RateLimit {
    burst: 256,
    per_sec: 128,
};
/// An Interest is admitted over a scope with a budget of answers
/// ([`LinkScope::answered`]) only while this fraction of its burst is left, as
/// `1 / ANSWER_ROOM`: the room the answers of the Interests already admitted
/// take (a window of 128 pieces of 4,096 bytes is 560 KB, a 32nd of the grant
/// link's 64 MiB is 2 MiB). An Interest that comes when less is left is Nacked
/// Congestion at once, where its Data, sent later, would be dropped silently
/// and its asker left to a timer; the budget itself, the bound on what is
/// sent, is not moved.
const ANSWER_ROOM: u32 = 32;
/// The frames a link receives that carry no network packet and no TxSequence
/// (acknowledgements, idle frames), together: 1,024 at once, then 1,024 a
/// second. An honest peer sends them from its idle-Ack pump, which ticks every
/// 5 ms (200 a second) and sends one frame, or a few when more acks are pending
/// than one frame holds, so at 100,000 packets a second received (a gigabit of
/// small packets: far past any scoped link) it sends about 600 a second. A
/// peer that floods them is held to this before the reliability layer reads
/// the acks in each (round 12, L1). They take no token of the link's frames.
pub const LINK_ONLY_FRAMES: RateLimit = RateLimit {
    burst: 1024,
    per_sec: 1024,
};
/// The frames a link receives that carry a TxSequence and no network packet:
/// 16 at once, then 4 a second. No honest peer sends one: a frame with a
/// TxSequence carries the fragment that sequence numbers
/// (`LpReliability::on_send`), and its acknowledgements carry none. Each one
/// would make this side remember the sequence for up to two RTOs and queue an
/// acknowledgement, so a flood of them is a table to fill (round 12, L1).
pub const STAMPED_LINK_ONLY_FRAMES: RateLimit = RateLimit {
    burst: 16,
    per_sec: 4,
};

/// Which packets one direction of a scoped link carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carries {
    /// Interests, within the scope's names.
    Interests,
    /// Data and Nacks, within the scope's names.
    Answers,
    /// Interests and their answers, within the scope's names: with every
    /// name, a full link bounded only by its rates.
    Everything,
}

/// A rate: `burst` at once, refilled at `per_sec`. Frames, or bytes where a
/// bucket counts those ([`LinkScope::bandwidth`]).
#[derive(Clone, Copy, Debug)]
pub struct RateLimit {
    pub burst: u32,
    pub per_sec: u32,
}

/// Some of the Interests the peer sends, held to a bucket of their own beside
/// the link's: the names `names` take a token of `rate` each, and an Interest
/// that finds none is dropped silently (no Nack, unlike one over the link's
/// rate: an exchange with a gate of its own, whose flood is told nothing),
/// counted, and without taking a token of the shared bucket. What the link's
/// own rate would allow of other names is not reduced by them.
pub struct RatedInterests {
    /// Whether an Interest of that name is rated apart.
    pub names: NameFilter,
    /// What those Interests take together over this link.
    pub rate: RateLimit,
}

/// Buckets shared by several links (all the links of a namespace a relay
/// serves, say): together they take no more than their [`RateLimit`]s, of
/// frames and, when given, of bytes.
pub struct SharedRate {
    rate: RateLimit,
    bandwidth: Option<RateLimit>,
    buckets: Mutex<(Bucket, Bucket)>,
}

impl SharedRate {
    pub fn new(rate: RateLimit, bandwidth: Option<RateLimit>) -> Self {
        Self {
            buckets: Mutex::new((
                Bucket::full(rate),
                Bucket::full(bandwidth.unwrap_or(RateLimit {
                    burst: 0,
                    per_sec: 0,
                })),
            )),
            rate,
            bandwidth,
        }
    }

    /// A frame of `len` bytes: a token of the frames and `len` of the bytes.
    fn take(&self, len: f64) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        buckets.0.take(self.rate, 1.0)
            && self
                .bandwidth
                .is_none_or(|bandwidth| buckets.1.take(bandwidth, len))
    }
}

/// Which way a [`FairMember`]'s bytes go: each has a bucket of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Bytes this side sends the peer.
    Tx,
    /// Bytes this side receives from the peer.
    Rx,
}

/// The least pool a [`FairShare`] divides among members that contend: 128 MiB/s
/// in each direction. It is a floor under what the links have carried, not a
/// cap: a member alone is not held to it, and a pool whose links carried more
/// divides that more ([`FairShare::carried`]).
pub const FAIR_CAPACITY: u64 = 128 * 1024 * 1024;
/// The default least rate a [`FairShare`] gives an active member that
/// contends with others: 256 KiB/s.
pub const FAIR_FLOOR: u64 = 256 * 1024;
/// The default window of a [`FairShare`]: the span an idle member stops
/// counting after, and the period its rates are recomputed in and the
/// pool's `carried` mark is measured and decayed in.
pub const FAIR_INTERVAL: Duration = Duration::from_secs(1);

/// What a pool's `carried` mark keeps after one `interval` without matching
/// it.
const FAIR_DECAY: f64 = 0.9;

/// A pool of bytes per second that the links of a namespace share *fairly*,
/// and that is work-conserving: it never holds back a member that is alone.
///
/// - A member is *active* while it has passed, or tried to pass, a frame in
///   the last `interval`, or joined in it.
/// - **Alone** (one member active), a member takes no bucket: every frame is
///   admitted, so only its link's own bounds hold it (congestion control,
///   flow control, the datagram headroom, the stream queue). The bytes it
///   passes are measured.
/// - **Contending** (two or more active), each active member has a token bucket
///   per [`Flow`] at `clamp(max(capacity, carried) / active, floor,
///   max(capacity, carried))` bytes per second, with a burst of one second's
///   worth; a frame longer than the burst waits for a full bucket and then
///   takes its whole length as debt, so the average is the rate. A member
///   that was alone starts from the bucket it last held, at most one burst
///   of its new rate: it gets no free burst beyond its share.
/// - `carried` (per flow) is a decaying high-water mark of the bytes per second
///   the pool's members were admitted, measured once per `interval`: it keeps
///   `0.9` of itself per interval and rises to the rate measured. Measured
///   while one member was alone, it is what that member's link carried.
///   Measured in an interval where members contended it never rises above the
///   pool they divided (a member's burst is not counted above it) and holds
///   there while they took nine tenths of it or more, so contention does not
///   ratchet the pool up and a pool the contenders use does not leak away.
///   `capacity` is the least pool contenders divide, so `carried` never
///   lowers it; the bytes of members contending are bounded by
///   `max(capacity, carried)` a second plus one burst per member (and the
///   `floor` of each, when there are many).
/// - A member idle for an `interval` costs the others nothing, and the
///   rates are recomputed once per `interval`, when a member joins and when an
///   idle member passes a frame again, from the members active then.
///
/// Memory is `O(members)`. A handle: clones share the pool. A link
/// [`join`](Self::join)s it.
#[derive(Clone)]
pub struct FairShare {
    inner: Arc<FairPool>,
}

struct FairPool {
    capacity: u64,
    floor: u64,
    interval: Duration,
    state: Mutex<FairState>,
}

struct FairState {
    next: u64,
    members: HashMap<u64, FairSlot>,
    /// The members counted active, as of the last recomputation.
    active: usize,
    /// What the pool holds per [`Flow`].
    flows: [FairFlow; 2],
    /// When the measuring window began.
    window: Option<Instant>,
    /// Whether two members or more were active at some time of the window.
    contended: bool,
}

#[derive(Clone, Copy)]
struct FairFlow {
    /// The bytes per second of each contending member, as of the last
    /// recomputation.
    rate: f64,
    /// The decaying high-water mark of the bytes per second admitted.
    carried: f64,
    /// The bytes admitted since the window began.
    admitted: f64,
}

struct FairSlot {
    joined: Instant,
    last_frame: Option<Instant>,
    buckets: [FairBucket; 2],
}

struct FairBucket {
    tokens: f64,
    at: Instant,
}

impl FairShare {
    /// A pool of `capacity` bytes per second at least (what contenders divide
    /// while the links have carried less), giving an active member that
    /// contends at least `floor` (and never more than the pool), over
    /// windows of `interval`.
    pub fn new(capacity: u64, floor: u64, interval: Duration) -> Self {
        let capacity = capacity.max(1);
        let flow = FairFlow {
            rate: capacity as f64,
            carried: 0.0,
            admitted: 0.0,
        };
        Self {
            inner: Arc::new(FairPool {
                capacity,
                floor: floor.min(capacity),
                interval: interval.max(Duration::from_millis(1)),
                state: Mutex::new(FairState {
                    next: 0,
                    members: HashMap::new(),
                    active: 0,
                    flows: [flow; 2],
                    window: None,
                    contended: false,
                }),
            }),
        }
    }

    /// A link of the namespace joins the pool. It leaves it when the member is
    /// dropped.
    ///
    /// The link counts as active from the moment it joins, for one `interval`, and the
    /// pool's rate is recomputed then with it counted: its first burst is its fair share of
    /// the pool as it is now, not the rate left over from when the pool had fewer members
    /// active (which, for links that join together after a quiet spell, would give each
    /// of them the whole pool's second).
    pub fn join(&self) -> FairMember {
        self.join_at(Instant::now())
    }

    /// [`join`](Self::join) at `now`.
    pub fn join_at(&self, now: Instant) -> FairMember {
        let pool = &*self.inner;
        let mut state = pool.lock();
        let id = state.next;
        state.next += 1;
        let slot = FairSlot {
            joined: now,
            last_frame: None,
            buckets: [0, 1].map(|_| FairBucket {
                tokens: 0.0,
                at: now,
            }),
        };
        state.members.insert(id, slot);
        state.window.get_or_insert(now);
        state.recompute(now, pool);
        // The buckets start at the rate that counts the joiner.
        let flows = state.flows;
        if let Some(slot) = state.members.get_mut(&id) {
            for (bucket, flow) in slot.buckets.iter_mut().zip(flows) {
                bucket.tokens = flow.rate;
            }
        }
        FairMember {
            pool: Arc::clone(&self.inner),
            id,
        }
    }

    /// The least pool contenders divide, in bytes per second, in each
    /// direction.
    pub fn capacity(&self) -> u64 {
        self.inner.capacity
    }

    /// How many members are active at `now`: those that passed or tried a
    /// frame in the last `interval`.
    pub fn active_at(&self, now: Instant) -> usize {
        self.inner.lock().active_at(now, self.inner.interval)
    }

    /// How many members are active now.
    pub fn active(&self) -> usize {
        self.active_at(Instant::now())
    }

    /// The bytes per second each member has when it contends in `flow`, as of
    /// the last recomputation: `max(capacity, carried)` over the members
    /// active (a member alone takes no bucket, whatever this is).
    pub fn rate(&self, flow: Flow) -> u64 {
        self.inner.lock().flows[flow as usize].rate as u64
    }

    /// The high-water mark of the bytes per second the members were admitted
    /// in `flow`, decayed, as of the last measurement. The pool contenders
    /// divide is the greater of this and [`capacity`](Self::capacity).
    pub fn carried(&self, flow: Flow) -> u64 {
        self.inner.lock().flows[flow as usize].carried as u64
    }
}

impl Default for FairShare {
    /// [`FAIR_CAPACITY`], [`FAIR_FLOOR`], [`FAIR_INTERVAL`].
    fn default() -> Self {
        Self::new(FAIR_CAPACITY, FAIR_FLOOR, FAIR_INTERVAL)
    }
}

impl FairPool {
    fn lock(&self) -> std::sync::MutexGuard<'_, FairState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What each of `active` contenders gets of a pool that carried `carried`.
    fn share(&self, carried: f64, active: usize) -> f64 {
        let pool = (self.capacity as f64).max(carried);
        (pool / active.max(1) as f64).clamp(self.floor as f64, pool)
    }
}

impl FairState {
    /// The members that passed or tried a frame in the last `interval`, or joined in it.
    fn active_at(&self, now: Instant, interval: Duration) -> usize {
        let within = |at: Instant| now.saturating_duration_since(at) < interval;
        self.members
            .values()
            .filter(|m| within(m.joined) || m.last_frame.is_some_and(within))
            .count()
    }

    /// Count the active members at `now` and set the rates from them.
    fn recompute(&mut self, now: Instant, pool: &FairPool) {
        self.active = self.active_at(now, pool.interval);
        self.contended |= self.active >= 2;
        for flow in &mut self.flows {
            flow.rate = pool.share(flow.carried, self.active);
        }
    }

    /// Close the measuring window at `now`: decay the `carried` marks, raise
    /// them to what was admitted (to no more than the pool, when members
    /// contended in the window), and recompute the rates.
    fn roll(&mut self, now: Instant, pool: &FairPool) {
        if self.window.is_some() {
            for flow in 0..self.flows.len() {
                self.flows[flow].carried = self.carried_after(flow, now, pool);
                self.flows[flow].admitted = 0.0;
            }
        }
        self.window = Some(now);
        self.contended = false;
        self.recompute(now, pool);
    }

    /// What the `carried` mark of `flow` becomes when the window closes at `now`: the one
    /// measurement [`roll`](Self::roll) makes, read without making it, so that
    /// [`FairMember::would_admit_at`] can divide the pool as `admit_at` will after the roll.
    fn carried_after(&self, flow: usize, now: Instant, pool: &FairPool) -> f64 {
        let flow = &self.flows[flow];
        let Some(start) = self.window else {
            return flow.carried;
        };
        let interval = pool.interval.as_secs_f64();
        let secs = now
            .saturating_duration_since(start)
            .as_secs_f64()
            .max(interval);
        let decay = FAIR_DECAY.powf(secs / interval);
        let mut measured = flow.admitted / secs;
        if self.contended {
            // Members that took (nearly) all of the pool hold it where it is;
            // their bursts are not counted above it.
            let pool_now = (pool.capacity as f64).max(flow.carried);
            if measured >= pool_now * FAIR_DECAY {
                measured = pool_now;
            }
        }
        (flow.carried * decay).max(measured)
    }
}

/// One link's place in a [`FairShare`]: its buckets, one per [`Flow`].
pub struct FairMember {
    pool: Arc<FairPool>,
    id: u64,
}

impl FairMember {
    /// Take `len` bytes of `flow` at `now`. A member alone in the pool is
    /// always admitted. `Err` is how long until the bucket holds enough (the
    /// frame's length, or a full bucket if it is longer), a time to wait or
    /// to drop for.
    pub fn admit_at(&self, flow: Flow, len: usize, now: Instant) -> Result<(), Duration> {
        let pool = &*self.pool;
        let mut state = pool.lock();
        let Some(slot) = state.members.get_mut(&self.id) else {
            return Ok(());
        };
        let within = |at: Instant| now.saturating_duration_since(at) < pool.interval;
        let was_active = within(slot.joined) || slot.last_frame.is_some_and(within);
        slot.last_frame = Some(now);
        let due = state
            .window
            .is_none_or(|at| now.saturating_duration_since(at) >= pool.interval);
        if due {
            state.roll(now, pool);
        } else if !was_active {
            // An idle member comes back: the rates count it from this frame.
            state.recompute(now, pool);
        }
        if state.active <= 1 {
            state.flows[flow as usize].admitted += len as f64;
            return Ok(());
        }
        let rate = state.flows[flow as usize].rate;
        let Some(slot) = state.members.get_mut(&self.id) else {
            return Ok(());
        };
        let bucket = &mut slot.buckets[flow as usize];
        let refill = now.saturating_duration_since(bucket.at).as_secs_f64() * rate;
        bucket.tokens = (bucket.tokens + refill).min(rate);
        bucket.at = now.max(bucket.at);
        let need = (len as f64).min(rate);
        if bucket.tokens >= need {
            bucket.tokens -= len as f64;
            state.flows[flow as usize].admitted += len as f64;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((need - bucket.tokens) / rate))
        }
    }

    /// [`admit_at`](Self::admit_at) at the current time.
    pub fn admit(&self, flow: Flow, len: usize) -> Result<(), Duration> {
        self.admit_at(flow, len, Instant::now())
    }

    /// Whether [`admit_at`](Self::admit_at) of `len` bytes of `flow` would pass at `now`,
    /// taking nothing: no tokens are spent, the member is not marked active, the window is
    /// not measured. It divides the pool as `admit_at` would at `now`: when `admit_at` would
    /// close the window first, with the `carried` mark it would measure and the members active
    /// then (this one counted); when it would count an idle member from this frame, the
    /// members active now and this one; otherwise as of the last recomputation. A member alone
    /// (or the only one active, counting this one) always would. So a frame this says room for
    /// is not refused by `admit_at` at the same instant, whatever the window does between.
    pub fn would_admit_at(&self, flow: Flow, len: usize, now: Instant) -> bool {
        let pool = &*self.pool;
        let state = pool.lock();
        let Some(slot) = state.members.get(&self.id) else {
            return true;
        };
        let within = |at: Instant| now.saturating_duration_since(at) < pool.interval;
        let was_active = within(slot.joined) || slot.last_frame.is_some_and(within);
        let due = state
            .window
            .is_none_or(|at| now.saturating_duration_since(at) >= pool.interval);
        let flow_pool = &state.flows[flow as usize];
        let (active, carried) = if due {
            (
                state.active_at(now, pool.interval) + usize::from(!was_active),
                state.carried_after(flow as usize, now, pool),
            )
        } else if !was_active {
            (state.active_at(now, pool.interval) + 1, flow_pool.carried)
        } else {
            (state.active, flow_pool.carried)
        };
        if active <= 1 {
            return true;
        }
        let rate = pool.share(carried, active);
        let bucket = &slot.buckets[flow as usize];
        let refill = now.saturating_duration_since(bucket.at).as_secs_f64() * rate;
        (bucket.tokens + refill).min(rate) >= (len as f64).min(rate)
    }

    /// [`would_admit_at`](Self::would_admit_at) at the current time.
    pub fn would_admit(&self, flow: Flow, len: usize) -> bool {
        self.would_admit_at(flow, len, Instant::now())
    }
}

impl Drop for FairMember {
    fn drop(&mut self) {
        self.pool.lock().members.remove(&self.id);
    }
}

/// Whether a packet of a name is within a scope's names.
pub type NameFilter = Box<dyn Fn(&Name) -> bool + Send + Sync>;

/// What a scoped link carries.
pub struct LinkScope {
    /// What the peer may send over the link.
    pub receives: Carries,
    /// What this side may send to the peer.
    pub sends: Carries,
    /// Whether a packet of that name is within the scope (both directions).
    pub names: Box<dyn Fn(&Name) -> bool + Send + Sync>,
    /// Bound on received packets.
    pub rate: RateLimit,
    /// A bound on the bytes received, checked after `rate`: a link bounded by
    /// bandwidth as well as by frames (`burst` must be at least the largest
    /// frame). `None`: frames only, which bounds bytes by the frame size.
    pub bandwidth: Option<RateLimit>,
    /// Interests of some names the peer sends, each class held to a bucket of
    /// its own after `rate`, before `shared` (an Interest takes a token of the
    /// first class that names it).
    pub rated: Vec<RatedInterests>,
    /// A bound on the Interests the peer sends, whatever their names,
    /// beside `rate` (which counts every frame, a Data fragment too): an
    /// Interest is a small frame that may cost this side a Data of kilobytes,
    /// so the Interests are bounded below the frames. An Interest over it is
    /// dropped, with a Congestion Nack as for any rate. `None`: only `rate`.
    pub interests: Option<RateLimit>,
    /// A bound on the bytes of answers (Data, Nacks and their fragments) this
    /// side sends the peer, counted in `ScopeState::sending` (`burst` must be
    /// at least the largest frame). An answer over it is dropped, so what a
    /// peer can make this side send is bounded by more than what it asks in
    /// Interests. `None`: no bound.
    pub answered: Option<RateLimit>,
    /// A bound on received packets shared with other links, checked after
    /// `rate`.
    pub shared: Option<Arc<SharedRate>>,
    /// For the log, when a packet is dropped: what the link carries and
    /// what to do to carry more.
    pub explain: String,
    /// When set, an answer (Data or Nack) the peer sends is carried only
    /// within it, besides being within `names`: a peer whose Interests go
    /// everywhere may answer for some names only. What this side sends is
    /// judged by `names` alone, unless it asks within it only
    /// ([`AnswersIn::asked`]).
    pub answers_in: Option<AnswersIn>,
    /// When set, an Interest the peer sends is carried only within it,
    /// besides being within `names`: a link whose names are wide (the names
    /// this side's own Interests go out under) may let the peer ask for some
    /// of them only. What this side sends is judged by `names` alone.
    pub interests_in: Option<InterestsIn>,
    /// When set, the scope narrows in place while [`Narrowing::when`] holds
    /// (asked at every packet), with no reconnect.
    pub narrowing: Option<Narrowing>,
    /// Where this link counts what it drops for rate and Nacks, with the
    /// host's other links.
    pub counts: Option<Arc<ScopeCounts>>,
}

/// Which answers the peer sends a scope carries ([`LinkScope::answers_in`]).
pub struct AnswersIn {
    /// An answer of a name within it is carried.
    pub names: NameFilter,
    /// Whether this side also asks for names within it only: an Interest of
    /// another is Nacked at once here, for its answer would not be taken and
    /// whoever asks would wait for it. Set only where every answer to such an
    /// Interest is outside `names` too, not just one of its name.
    pub asked: bool,
}

/// Which Interests the peer sends a scope carries ([`LinkScope::interests_in`]).
pub struct InterestsIn {
    /// An Interest of a name within it is carried.
    pub names: NameFilter,
    /// An Interest of a name outside `names` is also carried when it carries a
    /// ForwardingHint and every delegation of it is within `names`: an Interest
    /// steered toward those names, whatever it asks for (an NDNCERT client's
    /// fetch of its issued certificate, hinted toward the CA endpoint). Only an
    /// Interest whose frame carries it whole is judged by its hint.
    pub by_hint: bool,
}

impl InterestsIn {
    /// Whether the Interest of `name` (whole as `wire`, when the frame
    /// carries it whole) is carried.
    fn carries(&self, name: &Name, wire: Option<&Bytes>) -> bool {
        if (self.names)(name) {
            return true;
        }
        if !self.by_hint {
            return false;
        }
        let Some(interest) = wire.and_then(|w| ndn_packet::Interest::decode(w.clone()).ok()) else {
            return false;
        };
        interest
            .forwarding_hint()
            .is_some_and(|hint| !hint.is_empty() && hint.iter().all(|d| (self.names)(d)))
    }
}

/// What the scopes of a host's links dropped for rate and answered with a
/// Nack, in total, so a host's status can show it.
#[derive(Debug, Default)]
pub struct ScopeCounts {
    over_rate: AtomicU64,
    nacked: AtomicU64,
}

impl ScopeCounts {
    /// Frames dropped for a rate (the link's, its bandwidth's, its names' or
    /// a shared one): Interests, Data and fragments.
    pub fn over_rate(&self) -> u64 {
        self.over_rate.load(Ordering::Relaxed)
    }

    /// Congestion Nacks sent for the Interests dropped for a rate: at most
    /// one each, and none past [`CONGESTION_NACKS`].
    pub fn congestion_nacks(&self) -> u64 {
        self.nacked.load(Ordering::Relaxed)
    }
}

/// What a scope carries while it is narrowed: the same names and rates, other
/// kinds of packet. A link whose reason to be broad ended (a grant's last
/// entry, ndn-link §8.8) narrows to what the person may still be told.
pub struct Narrowing {
    /// Whether the scope is narrowed now.
    pub when: Box<dyn Fn() -> bool + Send + Sync>,
    /// What the peer may send while narrowed.
    pub receives: Carries,
    /// What this side may send while narrowed.
    pub sends: Carries,
}

/// What a scope did with a frame.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Judged {
    Pass,
    /// Dropped; `Some` is the Nack to send and the Interest it answers.
    Drop(Option<(NackReason, Bytes)>),
}

/// The fragmented packets of one direction whose verdict is known, by the
/// sequence of their first fragment.
#[derive(Default)]
struct Fragmented {
    passed: VecDeque<u64>,
}

impl Fragmented {
    fn remember(&mut self, base: u64) {
        if self.passed.len() == REMEMBERED_FRAGMENTED {
            self.passed.pop_front();
        }
        self.passed.push_back(base);
    }

    fn passed(&self, base: u64) -> bool {
        self.passed.contains(&base)
    }
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(rate: RateLimit) -> Self {
        Self {
            tokens: f64::from(rate.burst),
            at: Instant::now(),
        }
    }

    /// Refill for the time since the last take, then take `cost` tokens if
    /// there are that many.
    fn take(&mut self, rate: RateLimit, cost: f64) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.at).as_secs_f64() * f64::from(rate.per_sec);
        self.tokens = (self.tokens + refill).min(f64::from(rate.burst));
        self.at = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }

    /// Refill for the time since the last take, then whether there are
    /// `least` tokens, taking none.
    fn holds(&mut self, rate: RateLimit, least: f64) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.at).as_secs_f64() * f64::from(rate.per_sec);
        self.tokens = (self.tokens + refill).min(f64::from(rate.burst));
        self.at = now;
        self.tokens >= least
    }
}

/// A scope at work on one link: its verdicts, rate buckets and activity.
pub(crate) struct ScopeState {
    scope: LinkScope,
    inbound: Mutex<Fragmented>,
    outbound: Mutex<Fragmented>,
    bucket: Mutex<Bucket>,
    bandwidth_bucket: Mutex<Bucket>,
    /// One bucket per class of [`LinkScope::rated`], in its order.
    rated_buckets: Vec<Mutex<Bucket>>,
    /// The Interests of [`LinkScope::interests`].
    interest_bucket: Mutex<Bucket>,
    /// The bytes of answers of [`LinkScope::answered`].
    answered_bucket: Mutex<Bucket>,
    /// The frames with no packet in them ([`LINK_ONLY_FRAMES`]).
    link_only_bucket: Mutex<Bucket>,
    /// The frames with no packet in them that carry a TxSequence
    /// ([`STAMPED_LINK_ONLY_FRAMES`]).
    stamped_bucket: Mutex<Bucket>,
    /// What the link may still send of Congestion Nacks.
    nack_bucket: Mutex<Bucket>,
    started: Instant,
    /// Milliseconds after `started` of the last packet the scope passed.
    last_passed_ms: AtomicU64,
    dropped: AtomicU64,
    last_log: Mutex<Option<Instant>>,
}

impl ScopeState {
    pub(crate) fn new(scope: LinkScope) -> Self {
        let now = Instant::now();
        let none = RateLimit {
            burst: 0,
            per_sec: 0,
        };
        Self {
            bucket: Mutex::new(Bucket::full(scope.rate)),
            bandwidth_bucket: Mutex::new(Bucket::full(scope.bandwidth.unwrap_or(none))),
            rated_buckets: scope
                .rated
                .iter()
                .map(|rated| Mutex::new(Bucket::full(rated.rate)))
                .collect(),
            interest_bucket: Mutex::new(Bucket::full(scope.interests.unwrap_or(none))),
            answered_bucket: Mutex::new(Bucket::full(scope.answered.unwrap_or(none))),
            link_only_bucket: Mutex::new(Bucket::full(LINK_ONLY_FRAMES)),
            stamped_bucket: Mutex::new(Bucket::full(STAMPED_LINK_ONLY_FRAMES)),
            nack_bucket: Mutex::new(Bucket::full(CONGESTION_NACKS)),
            scope,
            inbound: Mutex::default(),
            outbound: Mutex::default(),
            started: now,
            last_passed_ms: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            last_log: Mutex::new(None),
        }
    }

    /// Whether the scope is narrowed now ([`Narrowing::when`], the judgement that picks what
    /// the link carries as NDN packets). A narrowed link is one whose reason to be broad ended
    /// (a grant's last entry, a departure): it carries no channel frames either.
    pub(crate) fn narrowed(&self) -> bool {
        self.scope
            .narrowing
            .as_ref()
            .is_some_and(|narrowing| (narrowing.when)())
    }

    /// Whether the scope never passed a packet (either way).
    pub(crate) fn unused(&self) -> bool {
        self.last_passed_ms.load(Ordering::Relaxed) == 0
    }

    /// How long the scope has passed no packet (either way).
    pub(crate) fn idle_for(&self) -> Duration {
        let last = Duration::from_millis(self.last_passed_ms.load(Ordering::Relaxed));
        self.started.elapsed().saturating_sub(last)
    }

    /// Judge a frame the peer sent. A frame carrying no network packet (an
    /// acknowledgement) takes no token of the link's frames, which the peer's
    /// packets use: acknowledgements of the fragments this side sends must not
    /// crowd them out. It takes one of a bucket of its own
    /// ([`LINK_ONLY_FRAMES`]), and when it carries a TxSequence one of a
    /// smaller one ([`STAMPED_LINK_ONLY_FRAMES`]).
    pub(crate) fn received(&self, frame: &Bytes) -> Judged {
        let packet = Packet::of(frame);
        if let Some(Packet::LinkOnly { stamped }) = packet {
            if !self.take_link_only(stamped) {
                self.note_over_rate(
                    if stamped {
                        "over the rate limit of frames that carry a TxSequence and no packet"
                    } else {
                        "over the rate limit of frames that carry no packet"
                    },
                    None,
                );
                return Judged::Drop(None);
            }
        } else {
            if !self.take_token() {
                return self.congested("over the rate limit", packet.as_ref());
            }
            if let (
                Some(rate),
                Some(Packet::Network {
                    kind: Kind::Interest,
                    ..
                }),
            ) = (self.scope.interests, &packet)
                && !self
                    .interest_bucket
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take(rate, 1.0)
            {
                return self.congested("over the rate limit of Interests", packet.as_ref());
            }
            if let (
                Some(budget),
                Some(Packet::Network {
                    kind: Kind::Interest,
                    ..
                }),
            ) = (self.scope.answered, &packet)
                && !self
                    .answered_bucket
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .holds(budget, f64::from(budget.burst / ANSWER_ROOM))
            {
                return self.congested(
                    "over the budget of bytes this side answers over the link: the answer to this Interest would not fit",
                    packet.as_ref(),
                );
            }
            if let Some(bandwidth) = self.scope.bandwidth
                && !self
                    .bandwidth_bucket
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take(bandwidth, bytes(frame))
            {
                return self.congested("over the bandwidth limit", packet.as_ref());
            }
            if let Some(Packet::Network {
                kind: Kind::Interest,
                name,
                ..
            }) = &packet
                && !self.take_rated(name)
            {
                self.note_over_rate("over the rate limit of its names", Some(name));
                return Judged::Drop(None);
            }
            if self
                .scope
                .shared
                .as_ref()
                .is_some_and(|shared| !shared.take(bytes(frame)))
            {
                return self.congested(
                    "over the rate limit shared with other links",
                    packet.as_ref(),
                );
            }
        }
        let interests_in = self.scope.interests_in.as_ref();
        self.judge(
            packet,
            self.carries(|n| n.receives, self.scope.receives),
            &self.inbound,
            interests_in,
            self.scope.answers_in.as_ref().map(|within| &*within.names),
        )
    }

    /// Whether an Interest of `name` is within the bucket of the first class
    /// of [`LinkScope::rated`] that names it (it takes a token), or is in none.
    fn take_rated(&self, name: &Name) -> bool {
        let Some((i, rated)) = self
            .scope
            .rated
            .iter()
            .enumerate()
            .find(|(_, rated)| (rated.names)(name))
        else {
            return true;
        };
        self.rated_buckets[i]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(rated.rate, 1.0)
    }

    /// A frame dropped for a rate: counted, and when it carries a whole
    /// Interest, answered with a Congestion Nack while the link's bound on
    /// those holds. Data and fragments are dropped without one (an asker of
    /// Data waits for its timer: there is nothing to say to a Data).
    fn congested(&self, what: &str, packet: Option<&Packet>) -> Judged {
        let name = match packet {
            Some(Packet::Network { name, .. }) => Some(name),
            _ => None,
        };
        self.note_over_rate(what, name);
        let Some(Packet::Network {
            kind: Kind::Interest,
            whole: Some(interest),
            ..
        }) = packet
        else {
            return Judged::Drop(None);
        };
        if !self
            .nack_bucket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(CONGESTION_NACKS, 1.0)
        {
            return Judged::Drop(None);
        }
        if let Some(counts) = &self.scope.counts {
            counts.nacked.fetch_add(1, Ordering::Relaxed);
        }
        Judged::Drop(Some((NackReason::Congestion, interest.clone())))
    }

    fn note_over_rate(&self, what: &str, name: Option<&Name>) {
        if let Some(counts) = &self.scope.counts {
            counts.over_rate.fetch_add(1, Ordering::Relaxed);
        }
        self.note_drop(what, name);
    }

    /// Judge a frame this side would send. An answer (a Data, a Nack, or a
    /// fragment of one) that passes takes its bytes of [`LinkScope::answered`]
    /// and is dropped, silently, when they are not there: a Data has no one to
    /// be Nacked to, and its asker's timer asks again.
    pub(crate) fn sending(&self, frame: &Bytes) -> Judged {
        let packet = Packet::of(frame);
        let answer = matches!(
            packet,
            Some(
                Packet::LaterFragment { .. }
                    | Packet::Network {
                        kind: Kind::Data | Kind::Nack,
                        ..
                    }
            )
        );
        if let Some(Packet::Network {
            kind: Kind::Interest,
            name,
            whole,
            ..
        }) = &packet
            && let Some(within) = self.scope.answers_in.as_ref().filter(|a| a.asked)
            && !(within.names)(name)
        {
            self.note_drop("an Interest whose answer is not taken", Some(name));
            let nack = whole.clone().map(|i| (NackReason::NoRoute, i));
            return Judged::Drop(nack);
        }
        let name = match &packet {
            Some(Packet::Network { name, .. }) if self.scope.answered.is_some() => {
                Some(name.clone())
            }
            _ => None,
        };
        let verdict = self.judge(
            packet,
            self.carries(|n| n.sends, self.scope.sends),
            &self.outbound,
            None,
            None,
        );
        if let (Judged::Pass, true, Some(budget)) = (&verdict, answer, self.scope.answered)
            && !self
                .answered_bucket
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(budget, bytes(frame))
        {
            self.note_over_rate(
                "over the budget of bytes this side answers over the link",
                name.as_ref(),
            );
            return Judged::Drop(None);
        }
        verdict
    }

    /// A frame with no packet in it: a token of [`LINK_ONLY_FRAMES`], and
    /// one of [`STAMPED_LINK_ONLY_FRAMES`] too when it carries a TxSequence.
    fn take_link_only(&self, stamped: bool) -> bool {
        if stamped
            && !self
                .stamped_bucket
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(STAMPED_LINK_ONLY_FRAMES, 1.0)
        {
            return false;
        }
        self.link_only_bucket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(LINK_ONLY_FRAMES, 1.0)
    }

    /// What one direction carries now: the narrowed kind while the scope is
    /// narrowed, else `plain`.
    fn carries(&self, narrowed: impl Fn(&Narrowing) -> Carries, plain: Carries) -> Carries {
        match &self.scope.narrowing {
            Some(n) if (n.when)() => narrowed(n),
            _ => plain,
        }
    }

    fn take_token(&self) -> bool {
        self.bucket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(self.scope.rate, 1.0)
    }

    fn judge(
        &self,
        packet: Option<Packet>,
        carries: Carries,
        fragmented: &Mutex<Fragmented>,
        interests: Option<&InterestsIn>,
        answers: Option<&(dyn Fn(&Name) -> bool + Send + Sync)>,
    ) -> Judged {
        let Some(packet) = packet else {
            self.note_drop("not a packet a link carries", None);
            return Judged::Drop(None);
        };
        let verdict = match packet {
            Packet::LinkOnly { .. } => return Judged::Pass,
            Packet::LaterFragment { base } => {
                if fragmented
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .passed(base)
                {
                    Judged::Pass
                } else {
                    self.note_drop("a fragment of a packet not carried", None);
                    Judged::Drop(None)
                }
            }
            Packet::Network {
                kind,
                name,
                whole,
                first_of,
            } => {
                let carried = match carries {
                    Carries::Interests => kind == Kind::Interest,
                    Carries::Answers => kind != Kind::Interest,
                    Carries::Everything => true,
                };
                let named = if kind == Kind::Interest {
                    interests.is_none_or(|within| within.carries(&name, whole.as_ref()))
                } else {
                    answers.is_none_or(|named| named(&name))
                };
                if carried && named && (self.scope.names)(&name) {
                    if let Some(base) = first_of {
                        fragmented
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remember(base);
                    }
                    Judged::Pass
                } else {
                    let what = match kind {
                        Kind::Interest => "an Interest",
                        Kind::Data => "a Data",
                        Kind::Nack => "a Nack",
                    };
                    self.note_drop(what, Some(&name));
                    Judged::Drop(
                        whole
                            .filter(|_| kind == Kind::Interest)
                            .map(|interest| (NackReason::NoRoute, interest)),
                    )
                }
            }
        };
        if verdict == Judged::Pass {
            let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            // Zero says that none did.
            self.last_passed_ms.store(ms.max(1), Ordering::Relaxed);
        }
        verdict
    }

    fn note_drop(&self, what: &str, name: Option<&Name>) {
        let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        let mut last = self.last_log.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| t.elapsed() < DROP_LOG_EVERY) {
            return;
        }
        *last = Some(Instant::now());
        let name = name.map(|n| format!(" for {n}")).unwrap_or_default();
        tracing::info!(
            target: "face.quic",
            dropped,
            "dropped {what}{name}: {}",
            self.scope.explain
        );
    }
}

/// A Nack for an Interest a scope dropped, as an NDNLPv2 frame.
pub(crate) fn nack_for(reason: NackReason, interest: &[u8]) -> Bytes {
    ndn_packet::lp::encode_lp_nack(reason, interest)
}

/// What a frame costs the bandwidth buckets: its length.
fn bytes(frame: &Bytes) -> f64 {
    f64::from(u32::try_from(frame.len()).unwrap_or(u32::MAX))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Interest,
    Data,
    Nack,
}

/// What a frame carries, as far as a scope cares.
enum Packet {
    /// No network packet (acknowledgements, idle frames); `stamped` when it
    /// carries a TxSequence, which no honest peer's does.
    LinkOnly { stamped: bool },
    /// A network packet whole, or the first fragment of one.
    Network {
        kind: Kind,
        name: Name,
        /// The whole packet, when the frame carries it whole.
        whole: Option<Bytes>,
        /// The sequence of the first fragment, when it is one.
        first_of: Option<u64>,
    },
    /// A fragment after the first, of the packet whose first fragment had
    /// sequence `base`.
    LaterFragment { base: u64 },
}

impl Packet {
    fn of(frame: &Bytes) -> Option<Self> {
        let (t, _) = ndn_tlv::read_varu64(frame).ok()?;
        if t != LP_PACKET {
            let (kind, name) = head(frame)?;
            return Some(Self::Network {
                kind,
                name,
                whole: Some(frame.clone()),
                first_of: None,
            });
        }
        let lp = LpPacket::decode(frame.clone()).ok()?;
        let Some(fragment) = lp.fragment else {
            return Some(Self::LinkOnly {
                stamped: lp.tx_sequence.is_some(),
            });
        };
        let count = lp.frag_count.unwrap_or(1);
        let index = lp.frag_index.unwrap_or(0);
        if count > 1 {
            let base = lp.sequence?.checked_sub(index)?;
            if index > 0 {
                return Some(Self::LaterFragment { base });
            }
            let (kind, name) = head(&fragment)?;
            return Some(Self::Network {
                kind: if lp.nack.is_some() { Kind::Nack } else { kind },
                name,
                whole: None,
                first_of: Some(base),
            });
        }
        let (kind, name) = head(&fragment)?;
        Some(Self::Network {
            kind: if lp.nack.is_some() { Kind::Nack } else { kind },
            name,
            whole: Some(fragment),
            first_of: None,
        })
    }
}

/// The kind and name at the head of a network packet (or of its first
/// fragment: the Name is its first element).
fn head(packet: &[u8]) -> Option<(Kind, Name)> {
    let (t, tn) = ndn_tlv::read_varu64(packet).ok()?;
    let kind = match t {
        INTEREST => Kind::Interest,
        DATA => Kind::Data,
        _ => return None,
    };
    let (_, ln) = ndn_tlv::read_varu64(packet.get(tn..)?).ok()?;
    let rest = packet.get(tn + ln..)?;
    let (nt, ntn) = ndn_tlv::read_varu64(rest).ok()?;
    if nt != NAME {
        return None;
    }
    let (nl, nln) = ndn_tlv::read_varu64(rest.get(ntn..)?).ok()?;
    let start = ntn + nln;
    let value = rest.get(start..start.checked_add(usize::try_from(nl).ok()?)?)?;
    Name::decode(Bytes::copy_from_slice(value))
        .ok()
        .map(|name| (kind, name))
}

#[cfg(test)]
#[path = "scope_tests.rs"]
mod tests;
