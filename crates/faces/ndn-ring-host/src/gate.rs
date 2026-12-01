//! The welcome gate's bookkeeping (SHAPES-RING §4.3, §9), apart from the ring so that its rules can
//! be tested without one.
//!
//! The sender queues `HELLO`, the binds, the standing values and a window's replay when it answers
//! an ask, and a reader of the ring starts at its registration point, so a welcome written before the
//! receiver attached would be missed. The heap calls `receiver_added` once per welcome it queues; the
//! gate then holds the stream frames until one more receiver is in: **an audience reader attached**
//! to the ring (the stream lane header's count of attaches moved) or the **relay slot's `keeps`
//! advanced** (a receiver behind the forwarder had its route come up).
//!
//! **A state, not a race.** The holder tells a delegated channel's author (`RECEIVER_ADDED`) and the
//! sibling that reads it (`READ_OPENED`) over two links, so the reader can attach before the author
//! hears of it. An attach is therefore **credited**: an audience reader that attached within
//! [`PRE_ARRIVAL`] before the welcome was queued, and that no welcome has used, is the receiver this
//! welcome is for, and the gate is open at once. An older one is not (the holder's witness, a reader
//! whose welcome went long ago): it pays for nothing, and the welcome waits for its own receiver.
//! A `Keep` is never credited: a route's `Keep`s go on for as long as it lives, and one that was
//! there says nothing of a new receiver.
//!
//! The relay page's words belong to the forwarder that holds the slot: a new forwarder (the slot was
//! granted again) starts its page at zero, so `keeps` is only comparable within one **epoch**. A
//! gate that sees the epoch change re-baselines: it then owes one `Keep` of the new forwarder.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// How long before a welcome was queued a reader's attach still counts as the one the welcome is
/// for: the skew of the holder's two links (it tells the author and the reader at once; either
/// can be first), not a clock that decides anything: an attach older than this makes the gate wait
/// for the receiver as it does for a `Keep`.
pub(crate) const PRE_ARRIVAL: Duration = Duration::from_millis(250);

/// The most attaches kept as credit: a ring has 32 places.
const CREDIT_MAX: usize = 32;

/// The three words the gate reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Words {
    /// Audience readers attached over the ring's life.
    pub attaches: u64,
    /// How many times the relay slot was granted.
    pub epoch: u64,
    /// `Keep`s the relay slot's forwarder took, within `epoch`.
    pub keeps: u64,
}

/// The gate of one ring: what the receivers judged in are owed (one attach or one `Keep` of one
/// epoch for each), and the attaches that came before the receiver they are for was judged in.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    /// Receivers judged in whose attach or `Keep` has not come.
    left: u64,
    /// The words as last looked at; `None` before the first look (which only sets the baseline).
    seen: Option<Words>,
    /// Audience attaches no welcome has used, oldest first, with when they were seen.
    credit: VecDeque<Instant>,
    /// A frame waited for the whole `ROUTE_WAIT` in vain: none is written until an attach or a
    /// keep comes (no route, no send).
    dropped: bool,
}

impl Gate {
    /// Look at the words as of `at`: each attach and each `Keep` since the last look is one
    /// receiver come (an unrelated one supplies the count it is and no more). They pay what is
    /// owed, attaches first; an attach beyond what is owed is credit for the welcome that is yet
    /// to be queued, and a `Keep` beyond it is nothing.
    pub(crate) fn observe(&mut self, now: Words, at: Instant) {
        let Some(seen) = self.seen.replace(now) else {
            return;
        };
        let attached = now.attaches.saturating_sub(seen.attaches);
        // A new forwarder, a new page: what was counted in the old one says nothing, and the
        // new page is read from where it stands now.
        let kept = if now.epoch == seen.epoch {
            now.keeps.saturating_sub(seen.keeps)
        } else {
            0
        };
        let by_attach = self.left.min(attached);
        self.left -= by_attach;
        self.left -= self.left.min(kept);
        for _ in 0..(attached - by_attach).min(CREDIT_MAX as u64) {
            if self.credit.len() >= CREDIT_MAX {
                self.credit.pop_front();
            }
            self.credit.push_back(at);
        }
    }

    /// A receiver was judged in: one more is owed on top of what is, unless a reader attached
    /// just before (within [`PRE_ARRIVAL`]) and no welcome has used it. (The heap calls
    /// `receiver_added` once per welcome it queues, so `N` calls are `N` welcomes, each of which
    /// a reader that attaches later would miss.)
    pub(crate) fn receiver_added(&mut self, now: Words, at: Instant) {
        self.observe(now, at);
        self.credit
            .retain(|seen| at.saturating_duration_since(*seen) <= PRE_ARRIVAL);
        if self.credit.pop_front().is_none() {
            self.left += 1;
        }
    }

    /// Whether a stream frame may be written now: nothing is owed, or what was owed came. When it
    /// did, the gate is open until the next receiver is judged in.
    pub(crate) fn open(&mut self, now: Words, at: Instant) -> bool {
        self.observe(now, at);
        if self.left == 0 {
            self.dropped = false;
            true
        } else {
            false
        }
    }

    /// Whether the gate gave up on a receiver and drops frames until something moves.
    pub(crate) fn dropping(&self) -> bool {
        self.dropped
    }

    /// The wait ran out and the ring has an audience reader that needs the frame: the frame goes,
    /// and the receiver that did not come is no longer waited for.
    pub(crate) fn stop_waiting(&mut self) {
        self.left = 0;
        self.dropped = false;
    }

    /// The wait ran out and nobody is there: this frame and the ones after it are dropped.
    pub(crate) fn give_up(&mut self) {
        self.dropped = true;
    }

    /// Whether a receiver is owed.
    #[cfg(test)]
    pub(crate) fn owes(&self) -> bool {
        self.left > 0
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;

    fn words(attaches: u64, epoch: u64, keeps: u64) -> Words {
        Words {
            attaches,
            epoch,
            keeps,
        }
    }

    /// The instant `ms` after a start every test of this module shares.
    fn at(ms: u64) -> Instant {
        static START: LazyLock<Instant> = LazyLock::new(Instant::now);
        *START + Duration::from_millis(ms)
    }

    #[test]
    fn nothing_owed_is_open() {
        let mut gate = Gate::default();
        assert!(gate.open(words(0, 0, 0), at(0)));
        assert!(!gate.dropping());
    }

    #[test]
    fn an_attach_or_a_keep_after_the_answer_opens_it() {
        let mut gate = Gate::default();
        gate.receiver_added(words(3, 1, 7), at(0));
        assert!(gate.owes());
        assert!(!gate.open(words(3, 1, 7), at(1)), "neither moved");
        assert!(
            gate.open(words(4, 1, 7), at(2)),
            "an audience reader attached"
        );
        assert!(!gate.owes());

        gate.receiver_added(words(4, 1, 7), at(3));
        assert!(!gate.open(words(4, 1, 7), at(4)));
        assert!(gate.open(words(4, 1, 8), at(5)), "a keep came");
    }

    /// F5: this test used to say `a_second_receiver_before_the_first_came_owes_one_not_two` and
    /// asserted that one attach opened the gate for both, which wrote B's welcome before B was
    /// there. A receiver judged in is a receiver owed.
    #[test]
    fn two_receivers_judged_in_together_owe_two() {
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 0), at(0));
        gate.receiver_added(words(0, 1, 0), at(0));
        assert!(
            !gate.open(words(1, 1, 0), at(1)),
            "one attach is one receiver of two"
        );
        assert!(
            gate.open(words(2, 1, 0), at(2)),
            "the second attach is the other"
        );

        let mut gate = Gate::default();
        gate.receiver_added(words(5, 1, 7), at(0));
        gate.receiver_added(words(5, 1, 7), at(0));
        assert!(
            !gate.open(words(5, 1, 8), at(1)),
            "a keep is one receiver of two"
        );
        assert!(
            gate.open(words(6, 1, 8), at(2)),
            "a keep and an attach are two"
        );

        // A receiver judged in after some had come is owed on top of what is still owed.
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 0), at(0));
        gate.receiver_added(words(0, 1, 0), at(0));
        assert!(!gate.open(words(1, 1, 0), at(1)));
        gate.receiver_added(words(1, 1, 0), at(2));
        assert!(
            !gate.open(words(2, 1, 0), at(3)),
            "one of the three still owed"
        );
        assert!(gate.open(words(3, 1, 0), at(4)));
    }

    #[test]
    fn a_new_forwarders_page_starts_at_zero_and_the_gate_rebaselines() {
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 40), at(0));
        // The forwarder was replaced: epoch 2, its page says 3 keeps. That is not 41.
        assert!(
            !gate.open(words(0, 2, 3), at(1)),
            "3 keeps of another page are not the keep that is owed"
        );
        assert!(
            gate.open(words(0, 2, 4), at(2)),
            "one more keep of the new page is"
        );

        // Without the rebaseline the old count would hold the gate shut for 38 keeps.
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 40), at(0));
        assert!(!gate.open(words(0, 2, 0), at(1)));
        assert!(gate.open(words(0, 2, 1), at(2)));
    }

    #[test]
    fn a_dropped_gate_stays_shut_until_something_moves() {
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 0), at(0));
        assert!(!gate.open(words(0, 1, 0), at(1)));
        gate.give_up();
        assert!(gate.dropping());
        assert!(!gate.open(words(0, 1, 0), at(2)), "owed still, so shut");
        assert!(gate.open(words(1, 1, 0), at(3)));
        assert!(!gate.dropping());
        assert!(gate.open(words(1, 1, 0), at(4)), "and open after");
    }

    #[test]
    fn stopping_to_wait_lets_the_frames_go() {
        let mut gate = Gate::default();
        gate.receiver_added(words(1, 1, 0), at(0));
        gate.stop_waiting();
        assert!(gate.open(words(1, 1, 0), at(1)));
    }

    /// The holder tells the author and the reader over two links: the reader may attach first,
    /// and the welcome is then not waited for a second for a reader that is there.
    #[test]
    fn a_reader_that_attached_just_before_pays_for_the_welcome() {
        let mut gate = Gate::default();
        gate.observe(words(0, 1, 0), at(0));
        gate.observe(words(1, 1, 0), at(100));
        gate.receiver_added(words(1, 1, 0), at(180));
        assert!(!gate.owes(), "the reader that attached is the receiver");
        assert!(gate.open(words(1, 1, 0), at(181)));
    }

    /// An attach is one welcome's receiver and no more: two welcomes and one early reader owe one.
    #[test]
    fn an_early_attach_pays_once() {
        let mut gate = Gate::default();
        gate.observe(words(0, 1, 0), at(0));
        gate.observe(words(1, 1, 0), at(100));
        gate.receiver_added(words(1, 1, 0), at(120));
        gate.receiver_added(words(1, 1, 0), at(121));
        assert!(gate.owes(), "the second welcome's receiver has not come");
        assert!(!gate.open(words(1, 1, 0), at(122)));
        assert!(gate.open(words(2, 1, 0), at(123)));
    }

    /// An attach older than the skew of the two links pays for nothing: the witness the holder
    /// attaches at `CHAN_OPEN`, a reader whose welcome went long ago.
    #[test]
    fn an_attach_from_long_before_pays_for_nothing() {
        let mut gate = Gate::default();
        gate.observe(words(0, 1, 0), at(0));
        gate.observe(words(1, 1, 0), at(10));
        gate.receiver_added(words(1, 1, 0), at(10 + PRE_ARRIVAL.as_millis() as u64 + 1));
        assert!(gate.owes());
        assert!(!gate.open(words(1, 1, 0), at(400)));
        assert!(gate.open(words(2, 1, 0), at(401)));
    }

    /// An attach that paid for a welcome already is not credit.
    #[test]
    fn an_attach_that_paid_what_was_owed_is_not_credit() {
        let mut gate = Gate::default();
        gate.observe(words(0, 1, 0), at(0));
        gate.receiver_added(words(0, 1, 0), at(1));
        assert!(gate.open(words(1, 1, 0), at(2)), "it was the receiver");
        gate.receiver_added(words(1, 1, 0), at(3));
        assert!(gate.owes(), "and pays for no second welcome");
    }

    /// A `Keep` that came before pays for nothing: the route's `Keep`s go on for as long as it
    /// lives, and they say nothing of the receiver a new welcome is for.
    #[test]
    fn a_keep_is_never_credit() {
        let mut gate = Gate::default();
        gate.observe(words(0, 1, 0), at(0));
        gate.observe(words(0, 1, 3), at(10));
        gate.receiver_added(words(0, 1, 3), at(20));
        assert!(gate.owes());
        assert!(gate.open(words(0, 1, 4), at(21)));
    }

    /// The credit is bounded by the ring's places.
    #[test]
    fn the_credit_is_bounded() {
        let mut gate = Gate::default();
        gate.observe(words(0, 1, 0), at(0));
        gate.observe(words(1_000, 1, 0), at(1));
        for i in 0..CREDIT_MAX as u64 {
            gate.receiver_added(words(1_000, 1, 0), at(2 + i));
            assert!(!gate.owes(), "welcome {i} was paid by an early reader");
        }
        gate.receiver_added(words(1_000, 1, 0), at(100));
        assert!(gate.owes(), "the credit was the ring's places and no more");
    }
}
