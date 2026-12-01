// ===========================================================================
// The reliable stream lane `S` of the broadcast ring (SHAPES-RING §3.4–§3.6, stage 2).
//
// A ring is a pair of lanes under one name, one secret and one control socket: the datagram lane
// `D` (lossy, `broadcast.rs`) and this one, a **reliable broadcast**: 32 slots of 131,081 octets
// (the geometry of `channel.md` §14.14's stream lane, one direction), a frame of at most 131,072,
// one writer, per-reader cursors, and the writer held back by its slowest live reader.
//
//   * S (writer RW, readers RO): magic | capacity | slot_size | tail (u64, frames published) |
//     waiting (u32, 0 or 1 + the index of the reader the writer is waiting for) | closed (u32) |
//     attaches (u64) | demoted[32] (u64 each: non-zero while that reader is demoted, the monotonic
//     nanosecond its penalty ends) | slots (seq u64 | len u32 | payload, read as a seqlock).
//   * Each reader's registry page gains (entry offsets): hold u32 @4 and hold_at u64 @24 (the relay
//     slot's declared wait, §3.5), cursor u64 @8 (frames consumed: **the reader's own word**, read-only
//     to the writer and to every other reader). The relay slot's reader also writes keeps, sink_limit,
//     an unsub count and the datagram hold in the same entry (offsets 32 to 63: `relay_words.rs`).
//
// The writer may write slot `t` only while every live, non-demoted reader's cursor is above
// `t - 32`. When it may not, `send_stream` waits: it drains the `room` eventfd, sets `waiting`,
// looks again, and awaits the `room` eventfd (edge-triggered, written by no one but a reader that
// has just advanced the cursor of the reader the writer waits for, and read by no one but the
// writer's own drain before it sets `waiting`: a reader that saturated the counter cannot make the
// advances of the others edgeless).
//
// **Demotion (§3.5): cumulative blocked time, not a no-movement clock.** Each reader has a
// `blocked` account. At every survey (the writer's look at the cursors: each pass of a waiting
// `send_stream`, at most `RING_WATCHDOG` (250 ms) apart, and the watchdog's), the time since the
// previous survey of that reader is booked as follows:
//   * the reader was the one the writer could not write past at the previous survey: the interval
//     is **blocked time**, at most `RING_SURVEY_GAP_MAX` of it (a longer gap means nobody asked
//     for room), less a **credit of `hold_max / 32` for every frame the reader consumed in it** (a
//     reader that keeps consuming is owed the time it takes: it holds the writer no longer than
//     one lane's turnover per `hold_max`); a net credit repays `blocked`;
//   * it was not: the time repays `blocked` (decays at the same rate).
// A reader that is the blocker with `blocked >= hold_max` is **demoted** (`RING_HOLD_DECLARED_FACTOR`
// times `hold_max`, 20 s, for the relay slot while its declared hold is fresh: the forwarder's own
// wait is bounded by `STREAM_HOLD_MAX` (10 s), so a declared wait is at most that long and the
// ring's writer must not demote the forwarder before it has demoted its slow sink: the writer's
// absolute cap). So a reader that never moves is demoted after `hold_max`; one that moves a frame
// now and then to look alive is demoted after a few moves (every move pays one `hold_max / 32`, not
// the whole wait); one that keeps up, or reads in bursts between idle times, never accrues. The
// writer's penalty then is 60 s doubling per repeat to 1 h, kept per reader process; the reader is
// told, on its next read, that it lost frames, and is re-admitted when the penalty has passed and it
// is within 16 frames of the tail.
// ===========================================================================

use super::*;
use std::collections::HashMap;
use std::sync::OnceLock;
use tokio::time::Instant;

/// Slots of the stream lane (`STREAM_LANE_CAPACITY`, `channel.md` §14.14).
pub const STREAM_SLOTS: u32 = super::super::STREAM_LANE_CAPACITY;
/// Octets of a stream slot's payload area (`STREAM_LANE_SLOT`).
pub const STREAM_SLOT_SIZE: u32 = super::super::STREAM_LANE_SLOT;
/// The longest frame the stream lane takes: 128 KiB, the shared-memory plane's stream frame.
pub const STREAM_FRAME_MAX: usize =
    super::super::STREAM_LANE_SLOT as usize - super::super::CHANNEL_RECORD_HEAD;

/// Readers a ring serves at once (the `demoted` array of the stream header has one word each).
pub const RING_MAX_READERS: u32 = 32;
/// How long the writer waits for the reader that holds it before it demotes that reader: **2 s**,
/// below the receivers' silence bound (3 s, `ndn-heap`'s `UNVERIFIED_MAX`, channel.md §15.7). While
/// the writer waits it writes no frame and **no checkpoint**, and a receiver that has frames no
/// verified checkpoint has listed ends its session `Unverifiable` after 3 s, so a wait that long
/// lets **one** stalled audience reader end every other reader's session and the forwarder's
/// remote receivers' (10 s did: channel.md §13.12 item 83). The relation
/// `RING_HOLD_MAX + 2 × RING_WATCHDOG < UNVERIFIED_MAX` (the writer looks at least every watchdog
/// and books a blocked interval one survey late) is asserted at compile time in `ndn-ring-host`,
/// the crate that sees both; [`RING_RELAY_HOLD_MAX`] under this one is asserted just below.
pub const RING_HOLD_MAX: Duration = Duration::from_secs(2);
/// The same for a **relay ring's** writer, whose own source lane (the forwarder's side-table lane,
/// which waits for a full sink at most `STREAM_HOLD_MAX`, 10 s) is waiting for this sink: one slow
/// local app is demoted before the lane gives up on the whole sink, and before the receivers
/// behind it end their sessions (half the ring's hold, so under the silence bound too).
pub const RING_RELAY_HOLD_MAX: Duration = Duration::from_secs(1);
const _: () = assert!(
    RING_RELAY_HOLD_MAX.as_millis() < RING_HOLD_MAX.as_millis(),
    "a relay ring's writer demotes a slow local reader before the ring it reads waits for the relay"
);
/// A demoted reader's first penalty (`STREAM_LOSSY_BASE`); it doubles per repeat.
pub const RING_LOSSY_BASE: Duration = Duration::from_secs(60);
/// The longest penalty, and how long a reader's record of penalties lasts after the last one ended.
pub const RING_LOSSY_MAX: Duration = Duration::from_secs(3600);
/// How old a relay slot's declared hold may be and still not be a stall.
pub const RING_HOLD_FRESH: Duration = Duration::from_secs(2);
/// The relay slot's declared hold extends the demotion bound by this factor, never removes it:
/// the forwarder's own wait for its sinks is bounded at its `STREAM_HOLD_MAX` (10 s), after which
/// it demotes the slow sink, so the ring's writer must not demote the forwarder first:
/// `RING_HOLD_DECLARED_FACTOR * hold_max` (20 s, as when the hold was 10 s and the factor 2) is the
/// writer's absolute cap for a relay slot that declares a wait. That wait is the forwarder's for a
/// slow **sink** (a link's receiver), not an audience reader's: the audience reader's bound is
/// [`RING_HOLD_MAX`] (channel.md §13.12 item 83 says what the longer one costs).
pub const RING_HOLD_DECLARED_FACTOR: u32 = 10;
/// A hold stamp this far in the future is still taken as written now (clock reads of two processes
/// differ by a little); one further ahead is stale.
const HOLD_STAMP_SLACK: Duration = Duration::from_millis(100);
/// The most blocked time one survey books for one reader: the writer looks at least every
/// [`RING_WATCHDOG`] while it waits, so a longer gap between two looks is time nobody asked for room.
const RING_SURVEY_GAP_MAX: Duration = Duration::from_millis(500);
/// A demoted reader is re-admitted when its cursor is within this many frames of the tail.
pub const RING_READMIT_WITHIN: u64 = 16;
/// How often a ring's watchdog looks at its readers, and the longest the writer's wait goes without
/// looking.
pub const RING_WATCHDOG: Duration = Duration::from_millis(250);
/// Penalty records kept (one per reader process); the oldest is dropped past this.
const PENALTY_TABLE_MAX: usize = 1024;

pub(super) const S_MAGIC: u64 = 0x4E44_4E5F_5354_524D; // b"NDN_STRM"
pub(super) const S_OFF_TAIL: usize = 64;
const S_OFF_WAITING: usize = 72;
const S_OFF_CLOSED: usize = 76;
const S_OFF_ATTACHES: usize = 80;
const S_OFF_DEMOTED: usize = 128; // RING_MAX_READERS u64 words
pub(super) const S_HEADER: usize = 512; // slots start here
pub(super) const BCAST_OFF_HOLD: usize = 4; // within a REG entry: u32, the relay slot's declared wait
pub(super) const BCAST_OFF_CURSOR: usize = 8; // within a REG entry: u64, frames consumed on the stream lane
pub(super) const BCAST_OFF_HOLD_AT: usize = 24; // within a REG entry: u64, monotonic ns of the declaration
pub(super) const BCAST_HDR_S_START: usize = 24; // in the REG header: the stream frame the reader starts at

pub(super) fn s_slot_stride(slot_size: u32) -> usize {
    BCAST_SLOT_HDR
        .saturating_add(slot_size as usize)
        .next_multiple_of(8)
}
pub(super) fn s_size(capacity: u32, slot_size: u32) -> usize {
    S_HEADER.saturating_add((capacity as usize).saturating_mul(s_slot_stride(slot_size)))
}

/// What a reader is in its ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingRole {
    /// An audience reader: it reads, and the writer gives it no more than the clock of a reader.
    Audience,
    /// The relay slot, the forwarder that carries the ring's frames to links: it may declare a wait
    /// on its own sinks, which the writer does not count as a stall while it is fresh.
    Relay,
    /// The holder's own reader of an attached app's ring (SHAPES-RING §6.5, witness mode): an
    /// audience reader in every way but one, it is **not counted as an attach**. The writer's
    /// welcome gate reads that count as "a receiver came" (§4.3), and the holder's witness is
    /// no receiver: counting it paid a welcome that was written before its receiver's route
    /// was up.
    Witness,
}

impl RingRole {
    pub(super) fn code(self) -> u8 {
        match self {
            RingRole::Audience => 0,
            RingRole::Relay => 1,
            RingRole::Witness => 2,
        }
    }
    pub(super) fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(RingRole::Audience),
            1 => Some(RingRole::Relay),
            2 => Some(RingRole::Witness),
            _ => None,
        }
    }
}

/// The clocks of a ring's flow control: the constants of §3.5, held in one place so a test can
/// shorten what it must not wait for in real time.
#[derive(Clone, Copy, Debug)]
pub struct RingTiming {
    /// How long the writer waits for the reader that holds it before it demotes that reader.
    pub hold_max: Duration,
    /// The first penalty of a demoted reader process.
    pub penalty_base: Duration,
    /// The longest penalty, and how long after the last one ended a process's record is kept.
    pub penalty_max: Duration,
    /// How old a relay slot's declared hold may be and still not be a stall.
    pub hold_fresh: Duration,
}

impl Default for RingTiming {
    fn default() -> Self {
        Self {
            hold_max: RING_HOLD_MAX,
            penalty_base: RING_LOSSY_BASE,
            penalty_max: RING_LOSSY_MAX,
            hold_fresh: RING_HOLD_FRESH,
        }
    }
}

impl RingTiming {
    /// The clocks of a relay ring's writer: the hold bound is half the forwarder's own.
    pub fn relay_writer() -> Self {
        Self {
            hold_max: RING_RELAY_HOLD_MAX,
            ..Self::default()
        }
    }
}

/// Why the stream lane did not take a frame.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StreamRefusal {
    /// The frame is longer than the lane's slot.
    #[error(
        "a stream frame of {size} octets is over the lane's {max}: fragment the message \
         (channel.md §19)"
    )]
    TooLarge {
        /// The frame's length.
        size: usize,
        /// The longest the lane takes.
        max: usize,
    },
    /// A reader that is not demoted has not read the oldest frame the lane holds, so there is no
    /// slot to write ([`try_send_stream`](BroadcastWriter::try_send_stream) only).
    #[error(
        "the stream lane is full: the reader it waits for has 32 frames unread; wait for room \
         (send_stream) or try again"
    )]
    Full,
    /// The writer's wait for room needs a Tokio runtime and there is none.
    #[error("waiting for room on the stream lane needs a running Tokio runtime ({0})")]
    NoRuntime(String),
}

/// Frames the reader lost to the writer lapping it, told where it lost them: the next frame it
/// reads is the oldest the lane still held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamGap {
    /// How many frames of the stream lane this reader did not get.
    pub missed: u64,
    /// How long its penalty still has to run, if it was demoted (it was: a reader that is not
    /// demoted is never lapped).
    pub demoted_for: Option<Duration>,
}

/// One thing a reader of the stream lane takes next.
#[derive(Debug, PartialEq, Eq)]
pub enum StreamItem {
    /// The next frame, a copy.
    Frame(Vec<u8>),
    /// Frames were lost; the next item is the oldest the lane still holds.
    Gap(StreamGap),
}

/// Penalties by reader process: the next one doubles the last while the record is fresh.
#[derive(Default)]
pub(super) struct PenaltyHistory {
    entries: HashMap<Option<i32>, PenaltyRecord>,
    seq: u64,
}

struct PenaltyRecord {
    last: Duration,
    ends: Instant,
    seq: u64,
}

impl PenaltyHistory {
    /// The penalty for a reader process (`key`: its pid, or `None` when the kernel did not say)
    /// demoted at `now`: [`RingTiming::penalty_base`] the first time, double the last while less
    /// than [`RingTiming::penalty_max`] has passed since the last one ended, never over the maximum.
    pub(super) fn next(&mut self, key: Option<i32>, now: Instant, t: &RingTiming) -> Duration {
        let penalty = match self.entries.get(&key) {
            Some(e) if now < e.ends + t.penalty_max => (e.last * 2).min(t.penalty_max),
            _ => t.penalty_base,
        };
        self.seq += 1;
        self.entries.insert(
            key,
            PenaltyRecord {
                last: penalty,
                ends: now + penalty,
                seq: self.seq,
            },
        );
        if self.entries.len() > PENALTY_TABLE_MAX
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, r)| r.seq)
                .map(|(k, _)| *k)
        {
            self.entries.remove(&oldest);
        }
        penalty
    }

    /// Records kept.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Monotonic nanoseconds: the clock every process of the machine agrees on, which is what a hold
/// stamp and a penalty end are written in.
pub(super) fn mono_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime fills the timespec it is given.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

impl Consumer {
    pub(super) fn word32(&self, off: usize) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.entry.as_ptr().add(BCAST_REG_HEADER + off) as *mut u32) }
    }
    pub(super) fn word64(&self, off: usize) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.entry.as_ptr().add(BCAST_REG_HEADER + off) as *mut u64) }
    }
    /// The reader's own word: stream frames it has consumed.
    fn cursor(&self) -> u64 {
        self.word64(BCAST_OFF_CURSOR).load(Ordering::Acquire)
    }
    /// Whether the reader declares a wait that is younger than `fresh` at `now_ns`. A stamp in the
    /// future beyond [`HOLD_STAMP_SLACK`] is not fresh: `u64::MAX` is no declaration for ever.
    pub(super) fn hold_fresh(&self, now_ns: u64, fresh: Duration) -> bool {
        if self.word32(BCAST_OFF_HOLD).load(Ordering::Acquire) == 0 {
            return false;
        }
        let at = self.word64(BCAST_OFF_HOLD_AT).load(Ordering::Acquire);
        match now_ns.checked_sub(at) {
            Some(age) => age < fresh.as_nanos() as u64,
            None => at - now_ns <= HOLD_STAMP_SLACK.as_nanos() as u64,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The writer's side.
// ---------------------------------------------------------------------------------------------

impl BroadcastWriter {
    /// Octets of address space a ring's two lanes map: the datagram lane of `capacity` slots of
    /// `slot_size` and the stream lane. What a host's budget of ring capacity counts.
    pub fn capacity_bytes(capacity: u32, slot_size: u32) -> usize {
        bcast_data_size(capacity, slot_size) + s_size(STREAM_SLOTS, STREAM_SLOT_SIZE)
    }

    /// Close the stream lane: its readers read what is left and then see the end. Dropping the writer
    /// does the same; a carrier calls it before it publishes its own end-of-stream frame.
    pub fn close_stream(&self) {
        self.s_closed().store(1, Ordering::Release);
    }

    pub(super) fn s_tail(&self) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.stream.as_ptr().add(S_OFF_TAIL) as *mut u64) }
    }
    fn s_waiting(&self) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.stream.as_ptr().add(S_OFF_WAITING) as *mut u32) }
    }
    pub(super) fn s_closed(&self) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.stream.as_ptr().add(S_OFF_CLOSED) as *mut u32) }
    }
    pub(super) fn s_attaches(&self) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.stream.as_ptr().add(S_OFF_ATTACHES) as *mut u64) }
    }
    pub(super) fn s_demoted(&self, idx: u32) -> &AtomicU64 {
        unsafe {
            AtomicU64::from_ptr(
                self.stream.as_ptr().add(S_OFF_DEMOTED + idx as usize * 8) as *mut u64
            )
        }
    }

    /// Stream frames published so far (the stream lane's tail).
    pub fn stream_published(&self) -> u64 {
        self.s_tail().load(Ordering::Acquire)
    }

    /// Readers that attached to the ring over its life (the count the stream header holds): what a
    /// sender's welcome gate watches for a new audience reader (§4.3).
    pub fn attaches(&self) -> u64 {
        self.s_attaches().load(Ordering::Acquire)
    }

    /// Times a reader was demoted over the ring's life.
    pub fn readers_demoted(&self) -> u64 {
        self.demoted_total.load(Ordering::Relaxed)
    }

    /// Readers demoted now.
    pub fn demoted_readers(&self) -> usize {
        self.state()
            .consumers
            .iter()
            .filter(|c| c.demoted.is_some())
            .count()
    }

    /// Wakes of the writer's wait that found it still blocked (a reader writing the room eventfd
    /// without having made room, or a stale edge): 64 in a row inside 10 ms make the wait poll on a
    /// 1 ms timer for 100 ms.
    pub fn room_spurious_wakes(&self) -> u64 {
        self.room_spurious.load(Ordering::Relaxed)
    }

    /// Demote reader `c`: the writer's room test ignores it for a penalty (the process's next one),
    /// it is told when it next reads, and the writer says so in its log.
    fn demote(&self, c: &mut Consumer, history: &mut PenaltyHistory, now: Instant, why: &str) {
        let penalty = history.next(c.pid, now, &self.timing);
        c.demoted = Some(now + penalty);
        c.blocked = Duration::ZERO;
        c.last_seen = None;
        c.blocking = false;
        let until = mono_ns().saturating_add(penalty.as_nanos() as u64).max(1);
        self.s_demoted(c.idx).store(until, Ordering::Release);
        self.demoted_total.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            "ring reader {} (pid {}) {why}: it is demoted for {penalty:?}, so the stream lane no \
             longer waits for it; it is told it lost frames when it next reads and is re-admitted \
             when its penalty has passed and it has caught up. Read the stream lane promptly, or \
             leave the channel — a reader that does not read holds the writer for {:?} each time",
            c.idx,
            c.pid
                .map_or_else(|| "unknown".to_owned(), |p| p.to_string()),
            self.timing.hold_max,
        );
    }

    /// Look at every reader's cursor against the stream tail `t`: demote the stalled, re-admit the
    /// caught up, and name the reader (if any) the next frame has to wait for.
    ///
    /// A reader that is not demoted is behind by at most the lane's slots, since the writer waits
    /// for it. A cursor **ahead** of the tail is clamped to it (it says its owner has read
    /// everything: the writer does not wait for it, and its owner loses its own frames). A cursor
    /// that **went back**, or that is further behind than the lane has slots, cannot be honest: that
    /// reader is demoted at once, not obeyed.
    ///
    /// **The demotion rule is cumulative blocked time**, not a clock that a cursor store resets
    /// (that let a reader holding the writer at one frame per bound live for ever). Per reader,
    /// `blocked` is the time it has been the one the writer cannot write past: an interval since the
    /// reader's previous survey that began with it as the blocker adds to `blocked` (at most
    /// [`RING_SURVEY_GAP_MAX`] of it) less `hold_max / 32` for every frame the reader consumed in
    /// it; any other interval, and a net credit, is subtracted (`blocked` never below zero), so a
    /// reader that keeps up between bursts recovers. A blocker with `blocked >=
    /// `[`RingTiming::hold_max`] is demoted; the relay slot, while it declares a wait younger than
    /// [`RingTiming::hold_fresh`] (and not stamped in the future), is demoted at
    /// [`RING_HOLD_DECLARED_FACTOR`] times that instead: the declaration extends the bound, it never
    /// removes it.
    fn survey(&self, st: &mut Wstate, t: u64, now: Instant) -> Option<u32> {
        let now_ns = mono_ns();
        let cap = self.s_capacity as u64;
        let pace = self.timing.hold_max / STREAM_SLOTS;
        let Wstate {
            consumers,
            history,
            safe_until: _,
            ..
        } = st;
        let mut blocker = None;
        let mut min_cur = u64::MAX;
        let mut readmitted = false;
        for c in consumers.iter_mut() {
            let cur = c.cursor().min(t);
            if let Some(until) = c.demoted {
                if now >= until && cur + RING_READMIT_WITHIN >= t {
                    c.demoted = None;
                    readmitted = true;
                    c.last_cursor = cur;
                    c.blocked = Duration::ZERO;
                    c.last_seen = None;
                    c.blocking = false;
                    self.s_demoted(c.idx).store(0, Ordering::Release);
                    tracing::info!(
                        "ring reader {} is re-admitted: its penalty has passed and it has caught \
                         up; the stream lane waits for it again",
                        c.idx
                    );
                }
                continue;
            }
            if cur < c.last_cursor || cur + cap < t {
                self.demote(
                    c,
                    history,
                    now,
                    "wrote a stream cursor that went back or is behind everything the lane holds",
                );
                continue;
            }
            let consumed = u32::try_from(cur - c.last_cursor).unwrap_or(u32::MAX);
            c.last_cursor = cur;
            let elapsed = c
                .last_seen
                .map_or(Duration::ZERO, |p| now.saturating_duration_since(p));
            c.last_seen = Some(now);
            if c.blocking {
                let waited = elapsed.min(RING_SURVEY_GAP_MAX);
                let credit = pace.saturating_mul(consumed);
                match waited.checked_sub(credit) {
                    Some(net) => c.blocked += net,
                    None => c.blocked = c.blocked.saturating_sub(credit - waited),
                }
            } else {
                c.blocked = c.blocked.saturating_sub(elapsed);
            }
            c.blocking = cur + cap <= t;
            if !c.blocking {
                min_cur = min_cur.min(cur); // it has a slot for the next frame
                continue;
            }
            // The writer cannot write slot `t` past this reader.
            let declared =
                c.role == RingRole::Relay && c.hold_fresh(now_ns, self.timing.hold_fresh);
            let bound = if declared {
                self.timing.hold_max * RING_HOLD_DECLARED_FACTOR
            } else {
                self.timing.hold_max
            };
            if c.blocked >= bound {
                self.demote(c, history, now, "did not read the stream lane");
                continue;
            }
            blocker = blocker.or(Some(c.idx));
        }
        st.safe_until = if blocker.is_some() || readmitted {
            0
        } else if min_cur == u64::MAX {
            u64::MAX // no live reader holds the writer
        } else {
            min_cur.saturating_add(cap)
        };
        blocker
    }

    /// The writer's one pass over the readers: what the watchdog runs every [`RING_WATCHDOG`], so a
    /// writer that is not waiting still demotes a reader that holds it, and still re-admits one that
    /// has caught up, and a reader that left is dropped. Cheap: one look at each reader's page.
    pub fn watchdog_tick(&self) {
        let mut st = self.state();
        st.consumers.retain(|c| !pipe_reader_gone(&c.pipe));
        let t = self.s_tail().load(Ordering::Relaxed);
        let _ = self.survey(&mut st, t, Instant::now());
    }

    /// Write one stream frame if the lane has room for it, without waiting. `Err(i)`: reader `i`
    /// is the one the frame waits for. A reader that left (its liveness pipe has no reader) holds
    /// nobody: it is dropped and the room test is made again.
    fn try_send_stream_locked(
        &self,
        st: &mut Wstate,
        frame: &[u8],
        announce: bool,
    ) -> Result<(), u32> {
        let t = loop {
            let t = self.s_tail().load(Ordering::Relaxed);
            if t < st.safe_until {
                break t;
            }
            match self.survey(st, t, Instant::now()) {
                None => break t,
                Some(by) => match st
                    .consumers
                    .iter()
                    .position(|c| c.idx == by && pipe_reader_gone(&c.pipe))
                {
                    Some(gone) => {
                        st.consumers.remove(gone);
                    }
                    None => return Err(by),
                },
            }
        };
        let slot = unsafe {
            self.stream.as_ptr().add(
                S_HEADER + (t % self.s_capacity as u64) as usize * s_slot_stride(self.s_slot_size),
            )
        };
        let seq = unsafe { AtomicU64::from_ptr(slot as *mut u64) };
        // The seqlock, writer side: the marker is stored Relaxed and **then a Release fence** keeps
        // the payload stores below it, so a reader that sees any payload store of this frame also sees
        // the marker (a Release store alone only orders what comes before it). The final Release
        // store publishes the finished frame. The payload stores race a reader's copy by design:
        // the reader's re-check of `seq` discards a copy the writer touched (formally a data race
        // in Rust's memory model, recorded in `channel.md` §13.12).
        seq.store(BCAST_WRITING, Ordering::Relaxed);
        fence(Ordering::Release);
        unsafe {
            (slot.add(8) as *mut u32).write_unaligned(frame.len() as u32);
            std::ptr::copy_nonoverlapping(frame.as_ptr(), slot.add(BCAST_SLOT_HDR), frame.len());
        }
        seq.store(t, Ordering::Release);
        self.s_tail().store(t.wrapping_add(1), Ordering::Release);
        self.bump_pubseq();
        self.stream_frames.fetch_add(1, Ordering::Relaxed);
        if announce {
            self.announce(st);
        }
        Ok(())
    }

    /// Write one stream frame if the lane has room, and never wait: [`Full`](StreamRefusal::Full)
    /// when a reader that is not demoted has the oldest frame the lane holds unread.
    pub fn try_send_stream(&self, frame: &[u8]) -> Result<(), StreamRefusal> {
        if frame.len() > STREAM_FRAME_MAX {
            return Err(StreamRefusal::TooLarge {
                size: frame.len(),
                max: STREAM_FRAME_MAX,
            });
        }
        let mut st = self.state();
        self.try_send_stream_locked(&mut st, frame, true)
            .map_err(|_| StreamRefusal::Full)
    }

    /// Whether the lane has room for the next frame now.
    pub fn stream_room(&self) -> bool {
        let mut st = self.state();
        let t = self.s_tail().load(Ordering::Relaxed);
        self.survey(&mut st, t, Instant::now()).is_none()
    }

    /// The room eventfd as the writer waits on it, registered with the runtime on first use.
    pub(super) fn room_rx(&self) -> Result<&tokio::io::unix::AsyncFd<OwnedFd>, StreamRefusal> {
        if let Some(rx) = self.room_rx.get() {
            return Ok(rx);
        }
        let fd = self
            .room
            .try_clone()
            .map_err(|e| StreamRefusal::NoRuntime(e.to_string()))?;
        let rx = tokio::io::unix::AsyncFd::with_interest(fd, tokio::io::Interest::READABLE)
            .map_err(|e| StreamRefusal::NoRuntime(e.to_string()))?;
        Ok(self.room_rx.get_or_init(|| rx))
    }

    /// Write one stream frame, waiting for room: it completes when the lane took the frame, and
    /// the frames of concurrent senders go in the order they asked. A reader that holds the writer
    /// for [`RingTiming::hold_max`] without reading is demoted and stops holding it, so the wait is
    /// bounded; the lane's promise is that a frame is held, not dropped, for every reader that reads.
    /// The wait: the writer first **drains the room eventfd** (a non-blocking `read(2)` of its own
    /// fd): a reader that wrote the counter to its ceiling would make every later room write fail
    /// with `EAGAIN` and produce no edge, so no honest reader could wake the writer, which would
    /// recover only at its backstop. Then it says which reader it waits for (`waiting`), looks once
    /// more (a reader that advanced before the word was set wrote nothing), and sleeps on the room
    /// eventfd, at most [`RING_WATCHDOG`] between looks so the demotion clock and a reader that left
    /// are seen. A reader that advances after `waiting` is set writes a counter that is zero, or one
    /// the attacker saturated again, which is an edge after the drain and wakes the writer to look
    /// again: no advance is lost. 64 wakes in a row that made no room inside 10 ms (a reader writing
    /// the eventfd for nothing) turn the wait into a 1 ms poll for 100 ms.
    pub async fn send_stream(&self, frame: &[u8]) -> Result<(), StreamRefusal> {
        if frame.len() > STREAM_FRAME_MAX {
            return Err(StreamRefusal::TooLarge {
                size: frame.len(),
                max: STREAM_FRAME_MAX,
            });
        }
        let _turn = self.stream_turn.lock().await;
        let waiting = Waiting(self);
        let mut guard = WakeGuard::default();
        let mut woke = false;
        loop {
            let by = match self.try_once(frame) {
                Ok(()) => return Ok(()),
                Err(by) => by,
            };
            if woke {
                // Woken, and still no room: a wake that made none.
                self.room_spurious.fetch_add(1, Ordering::Relaxed);
                guard.note_empty(Instant::now());
            }
            self.drain_room();
            waiting.set(by);
            match self.try_once(frame) {
                Ok(()) => return Ok(()),
                Err(again) if again != by => waiting.set(again),
                Err(_) => {}
            }
            woke = false;
            if guard.polling(Instant::now()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            } else {
                let rx = self.room_rx()?;
                tokio::select! {
                    edge = rx.readable() => {
                        if let Ok(mut g) = edge {
                            g.clear_ready();
                            woke = true;
                        }
                    }
                    _ = tokio::time::sleep(RING_WATCHDOG) => {}
                }
            }
        }
    }

    /// Empty the room eventfd's counter, so the next room write by a reader is an edge whatever the
    /// counter was; `EAGAIN` (already zero) is the normal answer and ignored.
    fn drain_room(&self) {
        let mut counter = [0u8; 8];
        // SAFETY: a non-blocking read of 8 octets into a buffer of 8 from the writer's own eventfd.
        unsafe { libc::read(self.room.as_raw_fd(), counter.as_mut_ptr().cast(), 8) };
    }

    /// One attempt to write `frame`, under the writer's lock, which is not held across a wait.
    fn try_once(&self, frame: &[u8]) -> Result<(), u32> {
        let mut st = self.state();
        self.try_send_stream_locked(&mut st, frame, true)
    }
}

/// The word that says the writer waits for a reader, cleared when it stops.
struct Waiting<'a>(&'a BroadcastWriter);

impl Waiting<'_> {
    /// Say the writer waits for reader `idx`, then fence: the writer's look at the cursors that
    /// follows is ordered against a reader's cursor store and look at this word, so one of the two
    /// sees the other.
    fn set(&self, idx: u32) {
        self.0.s_waiting().store(idx + 1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.s_waiting().store(0, Ordering::Release);
    }
}

impl Drop for BroadcastWriter {
    /// The writer ends: tell the readers of the stream lane it is closed, so they read what is left
    /// and then see the end (the datagram lane's end is the frame the carrier publishes, and the
    /// liveness pipe's close for a writer that died).
    fn drop(&mut self) {
        self.s_closed().store(1, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------------------------
// The reader's side.
// ---------------------------------------------------------------------------------------------

/// Outcome of a single non-blocking peek at the stream lane.
enum SPeek {
    Item(StreamItem),
    /// The writer closed the lane and every frame it published has been read.
    End,
    Empty,
    /// The slot is mid-write or was overwritten under the copy: look again.
    Retry,
}

impl BroadcastReader {
    fn s_tail(&self) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.stream.as_ptr().add(S_OFF_TAIL) as *mut u64) }
    }
    fn s_waiting(&self) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.stream.as_ptr().add(S_OFF_WAITING) as *mut u32) }
    }
    fn s_closed(&self) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.stream.as_ptr().add(S_OFF_CLOSED) as *mut u32) }
    }
    fn s_demoted(&self) -> &AtomicU64 {
        unsafe {
            AtomicU64::from_ptr(
                self.stream
                    .as_ptr()
                    .add(S_OFF_DEMOTED + self.idx as usize * 8) as *mut u64,
            )
        }
    }
    pub(super) fn entry32(&self, off: usize) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.reg.as_ptr().add(BCAST_REG_HEADER + off) as *mut u32) }
    }
    pub(super) fn entry64(&self, off: usize) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.reg.as_ptr().add(BCAST_REG_HEADER + off) as *mut u64) }
    }

    /// The reader's role in its ring.
    pub fn role(&self) -> RingRole {
        self.role
    }

    /// Stream frames this reader has consumed (its cursor, the word the writer reads to know what
    /// it may overwrite).
    pub fn stream_cursor(&self) -> u64 {
        self.s_next.load(Ordering::Relaxed)
    }

    /// Stream frames the writer has published so far.
    pub fn stream_published(&self) -> u64 {
        self.s_tail().load(Ordering::Acquire)
    }

    /// Stream frames this reader lost to the writer lapping it (it was demoted, and read too slowly
    /// to catch up before the writer went round).
    pub fn stream_missed(&self) -> u64 {
        self.s_missed.load(Ordering::Relaxed)
    }

    /// Gaps this reader was told of.
    pub fn stream_gaps(&self) -> u64 {
        self.gaps.load(Ordering::Relaxed)
    }

    /// `write(2)` calls this reader made to the room eventfd: one for each frame it consumed while
    /// the writer was waiting for **it**, none otherwise.
    pub fn room_writes(&self) -> u64 {
        self.room_writes.load(Ordering::Relaxed)
    }

    /// Declare that this reader is waiting on its own sinks and is not stalled (the relay slot,
    /// §3.5): the writer does not run its hold clock for a reader whose declaration is younger than
    /// [`RING_HOLD_FRESH`]. Call it again at least once a second while the wait lasts; a declaration
    /// that is not refreshed goes stale and the reader is demoted like any other. Only the relay
    /// slot's declaration is honoured.
    pub fn declare_hold(&self) {
        self.entry64(BCAST_OFF_HOLD_AT)
            .store(mono_ns(), Ordering::Release);
        self.entry32(BCAST_OFF_HOLD).store(1, Ordering::Release);
    }

    /// The wait the reader declared is over.
    pub fn clear_hold(&self) {
        self.entry32(BCAST_OFF_HOLD).store(0, Ordering::Release);
    }

    /// Say where this reader has got to: the writer's room test reads it.
    pub(super) fn set_cursor(&self, v: u64) {
        self.entry64(BCAST_OFF_CURSOR).store(v, Ordering::Release);
    }

    /// How long this reader's penalty has left, if the writer demoted it.
    pub(super) fn demoted_for(&self) -> Option<Duration> {
        match self.s_demoted().load(Ordering::Acquire) {
            0 => None,
            until => Some(Duration::from_nanos(until.saturating_sub(mono_ns()))),
        }
    }

    fn peek_stream(&self) -> SPeek {
        // `closed` first, then the tail: a frame published before the writer closed is seen.
        let closed = self.s_closed().load(Ordering::Acquire) != 0;
        let t = self.s_tail().load(Ordering::Acquire);
        let next = self.s_next.load(Ordering::Relaxed);
        if next >= t {
            return if closed { SPeek::End } else { SPeek::Empty };
        }
        // The writer went round: the frames older than the lane holds are gone. Tell the reader.
        let oldest = t.saturating_sub(self.s_capacity as u64);
        if next < oldest {
            let missed = oldest - next;
            self.s_next.store(oldest, Ordering::Relaxed);
            self.set_cursor(oldest);
            self.s_missed.fetch_add(missed, Ordering::Relaxed);
            self.gaps.fetch_add(1, Ordering::Relaxed);
            return SPeek::Item(StreamItem::Gap(StreamGap {
                missed,
                demoted_for: self.demoted_for(),
            }));
        }
        let slot = unsafe {
            self.stream.as_ptr().add(
                S_HEADER
                    + (next % self.s_capacity as u64) as usize * s_slot_stride(self.s_slot_size),
            )
        };
        let seq = unsafe { AtomicU64::from_ptr(slot as *mut u64) };
        // The seqlock, reader side: the first load is Acquire, so the copy below is not hoisted above
        // it; the copy races the writer's payload stores by design (a demoted reader can be lapped
        // under it), and the re-check after an Acquire fence discards a copy the writer touched.
        // Formally a data race in Rust's model (`channel.md` §13.12); the result is never used
        // unless the re-check passes.
        if seq.load(Ordering::Acquire) != next {
            // Mid-write, or already overwritten (the tail read above is then stale): look again.
            return SPeek::Retry;
        }
        let len = unsafe { (slot.add(8) as *const u32).read_unaligned() as usize }
            .min(self.s_slot_size as usize);
        // One write of the octets, not a zero-fill and then the copy: the buffer is only exposed
        // after the seqlock check below passes.
        let mut buf = Vec::<u8>::with_capacity(len);
        unsafe {
            std::ptr::copy_nonoverlapping(slot.add(BCAST_SLOT_HDR), buf.as_mut_ptr(), len);
            buf.set_len(len);
        }
        // Seqlock check: the fence keeps the copy above this load, which is then Relaxed.
        fence(Ordering::Acquire);
        if seq.load(Ordering::Relaxed) != next {
            return SPeek::Retry;
        }
        self.s_next.store(next + 1, Ordering::Relaxed);
        self.set_cursor(next + 1);
        // The cursor store and the look at `waiting` are ordered against the writer's `waiting`
        // store and its look at the cursors: one of the two sees the other.
        fence(Ordering::SeqCst);
        if self.s_waiting().load(Ordering::Relaxed) == self.idx + 1 {
            let one = 1u64.to_ne_bytes();
            unsafe { libc::write(self.room_tx.as_raw_fd(), one.as_ptr().cast(), 8) };
            self.room_writes.fetch_add(1, Ordering::Relaxed);
        }
        SPeek::Item(StreamItem::Frame(buf))
    }

    /// One look at the stream lane: `Ready(None)` when the writer closed it and it is drained.
    pub(super) fn look_stream(&self) -> Look<Option<StreamItem>> {
        let budget = 4 * self.s_capacity as u64 + 16;
        for _ in 0..budget {
            match self.peek_stream() {
                SPeek::Item(i) => return Look::Ready(Some(i)),
                SPeek::End => return Look::Ready(None),
                SPeek::Empty => {
                    self.in_stuck.store(false, Ordering::Relaxed);
                    return Look::Empty;
                }
                SPeek::Retry => std::hint::spin_loop(),
            }
        }
        Look::Stuck
    }

    /// Non-blocking receive of the next item of the stream lane: a frame (a copy), or the gap a
    /// demotion made. `None` if nothing is there now, or the writer closed the lane and it is
    /// drained.
    pub fn try_recv_stream(&self) -> Option<StreamItem> {
        match self.look_stream() {
            Look::Ready(i) => i,
            Look::Empty => None,
            Look::Stuck => {
                self.note_stuck();
                None
            }
        }
    }

    /// Blocking (async) receive of the next item of the stream lane, in the order of the writer's
    /// sequences. `None` when the writer is gone (it closed the lane, or died) and every frame it
    /// published has been read. Taking the next item is the back pressure: a reader that does not
    /// call this holds the writer, for at most the hold bound, and is then demoted.
    ///
    /// Cancel-safe.
    pub async fn recv_stream(&self) -> Option<StreamItem> {
        self.wait_for(|| self.look_stream()).await.flatten()
    }
}

/// Where the writer's wait for room holds its room eventfd, once there is a runtime to register
/// it with.
pub(super) type RoomRx = OnceLock<tokio::io::unix::AsyncFd<OwnedFd>>;
