//! The welcome gate's bookkeeping (SHAPES-RING §4.3), apart from the ring so that its rules can be
//! tested without one.
//!
//! The sender queues `HELLO`, the binds, the standing values and a window's replay when it answers
//! an ask, and a reader of the ring starts at its registration point, so a welcome written before the
//! receiver attached would be missed. The heap calls `receiver_added` once per welcome it queues; the
//! gate then holds the stream frames until one more receiver is in: **an audience reader attached**
//! to the ring (the stream lane header's count of attaches moved) or the **relay slot's `keeps`
//! advanced** (a receiver behind the forwarder had its route come up).
//!
//! The relay page's words belong to the forwarder that holds the slot: a new forwarder (the slot was
//! granted again) starts its page at zero, so `keeps` is only comparable within one **epoch**. A
//! gate that sees the epoch change re-baselines: it then owes one `Keep` of the new forwarder.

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

/// What the receivers judged in are owed: one attach or one `Keep` (of one epoch) for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Owed {
    /// Receivers still to come.
    left: u64,
    /// The words as last looked at.
    seen: Words,
}

impl Owed {
    /// A receiver was judged in with the words as `now` says.
    pub(crate) fn new(now: Words) -> Owed {
        Owed { left: 1, seen: now }
    }

    /// Another receiver was judged in before the gate opened: one more is owed on top of what is.
    /// (The heap calls `receiver_added` once per welcome it queues, so `N` calls are `N`
    /// welcomes, each of which a reader that attaches later would miss.)
    pub(crate) fn again(&mut self, now: Words) {
        self.met(now);
        self.left += 1;
    }

    /// Whether what was owed has come, as the words say now. Each attach and each `Keep` since the
    /// last look is one receiver come: an unrelated one supplies the count it is and no more.
    pub(crate) fn met(&mut self, now: Words) -> bool {
        let attached = now.attaches.saturating_sub(self.seen.attaches);
        // A new forwarder, a new page: what was counted in the old one says nothing, and the
        // new page is read from where it stands now.
        let kept = if now.epoch == self.seen.epoch {
            now.keeps.saturating_sub(self.seen.keeps)
        } else {
            0
        };
        self.left = self.left.saturating_sub(attached + kept);
        self.seen = now;
        self.left == 0
    }
}

/// The gate of one ring.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    owed: Option<Owed>,
    /// A frame waited for the whole `ROUTE_WAIT` in vain: none is written until an attach or a
    /// keep comes (no route, no send).
    dropped: bool,
}

impl Gate {
    /// A receiver was judged in.
    pub(crate) fn receiver_added(&mut self, now: Words) {
        match &mut self.owed {
            Some(owed) => owed.again(now),
            None => self.owed = Some(Owed::new(now)),
        }
    }

    /// Whether a stream frame may be written now: nothing is owed, or what was owed came. When it
    /// did, the gate is open until the next receiver is judged in.
    pub(crate) fn open(&mut self, now: Words) -> bool {
        let Some(owed) = &mut self.owed else {
            return !self.dropped;
        };
        if owed.met(now) {
            self.owed = None;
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
        self.owed = None;
        self.dropped = false;
    }

    /// The wait ran out and nobody is there: this frame and the ones after it are dropped.
    pub(crate) fn give_up(&mut self) {
        self.dropped = true;
    }

    /// Whether a receiver is owed.
    #[cfg(test)]
    pub(crate) fn owes(&self) -> bool {
        self.owed.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(attaches: u64, epoch: u64, keeps: u64) -> Words {
        Words {
            attaches,
            epoch,
            keeps,
        }
    }

    #[test]
    fn nothing_owed_is_open() {
        let mut gate = Gate::default();
        assert!(gate.open(words(0, 0, 0)));
        assert!(!gate.dropping());
    }

    #[test]
    fn an_attach_or_a_keep_after_the_answer_opens_it() {
        let mut gate = Gate::default();
        gate.receiver_added(words(3, 1, 7));
        assert!(gate.owes());
        assert!(!gate.open(words(3, 1, 7)), "neither moved");
        assert!(gate.open(words(4, 1, 7)), "an audience reader attached");
        assert!(!gate.owes());

        gate.receiver_added(words(4, 1, 7));
        assert!(!gate.open(words(4, 1, 7)));
        assert!(gate.open(words(4, 1, 8)), "a keep came");
    }

    /// F5: this test used to say `a_second_receiver_before_the_first_came_owes_one_not_two` and
    /// asserted that one attach opened the gate for both, which wrote B's welcome before B was
    /// there. A receiver judged in is a receiver owed.
    #[test]
    fn two_receivers_judged_in_together_owe_two() {
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 0));
        gate.receiver_added(words(0, 1, 0));
        assert!(
            !gate.open(words(1, 1, 0)),
            "one attach is one receiver of two"
        );
        assert!(gate.open(words(2, 1, 0)), "the second attach is the other");

        let mut gate = Gate::default();
        gate.receiver_added(words(5, 1, 7));
        gate.receiver_added(words(5, 1, 7));
        assert!(!gate.open(words(5, 1, 8)), "a keep is one receiver of two");
        assert!(gate.open(words(6, 1, 8)), "a keep and an attach are two");

        // A receiver judged in after some had come is owed on top of what is still owed.
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 0));
        gate.receiver_added(words(0, 1, 0));
        assert!(!gate.open(words(1, 1, 0)));
        gate.receiver_added(words(1, 1, 0));
        assert!(!gate.open(words(2, 1, 0)), "one of the three still owed");
        assert!(gate.open(words(3, 1, 0)));
    }

    #[test]
    fn a_new_forwarders_page_starts_at_zero_and_the_gate_rebaselines() {
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 40));
        // The forwarder was replaced: epoch 2, its page says 3 keeps. That is not 41.
        assert!(
            !gate.open(words(0, 2, 3)),
            "3 keeps of another page are not the keep that is owed"
        );
        assert!(
            gate.open(words(0, 2, 4)),
            "one more keep of the new page is"
        );

        // Without the rebaseline the old count would hold the gate shut for 38 keeps.
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 40));
        assert!(!gate.open(words(0, 2, 0)));
        assert!(gate.open(words(0, 2, 1)));
    }

    #[test]
    fn a_dropped_gate_stays_shut_until_something_moves() {
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 0));
        assert!(!gate.open(words(0, 1, 0)));
        gate.give_up();
        assert!(gate.dropping());
        assert!(!gate.open(words(0, 1, 0)), "owed still, so shut");
        assert!(gate.open(words(1, 1, 0)));
        assert!(!gate.dropping());
        assert!(gate.open(words(1, 1, 0)), "and open after");
    }

    #[test]
    fn stopping_to_wait_lets_the_frames_go() {
        let mut gate = Gate::default();
        gate.receiver_added(words(1, 1, 0));
        gate.stop_waiting();
        assert!(gate.open(words(1, 1, 0)));
    }
}
