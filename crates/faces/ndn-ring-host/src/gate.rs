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

/// What a receiver judged in is owed: one more attach, or one more `Keep` of the epoch it was owed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Owed {
    attaches: u64,
    epoch: u64,
    keeps: u64,
}

impl Owed {
    /// A receiver was judged in with the words as `now` says.
    pub(crate) fn new(now: Words) -> Owed {
        Owed {
            attaches: now.attaches + 1,
            epoch: now.epoch,
            keeps: now.keeps + 1,
        }
    }

    /// Another receiver was judged in before the gate opened for the first: one more is owed, not
    /// two for each.
    pub(crate) fn again(&mut self, now: Words) {
        self.attaches = self.attaches.max(now.attaches + 1);
        if now.epoch == self.epoch {
            self.keeps = self.keeps.max(now.keeps + 1);
        } else {
            self.epoch = now.epoch;
            self.keeps = now.keeps + 1;
        }
    }

    /// Whether what was owed has come, as the words say now.
    pub(crate) fn met(&mut self, now: Words) -> bool {
        if now.epoch != self.epoch {
            // A new forwarder, a new page: what was counted in the old one says nothing. Owe one
            // more than the new page says now.
            self.epoch = now.epoch;
            self.keeps = now.keeps + 1;
        }
        now.attaches >= self.attaches || now.keeps >= self.keeps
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

    #[test]
    fn a_second_receiver_before_the_first_came_owes_one_not_two() {
        let mut gate = Gate::default();
        gate.receiver_added(words(0, 1, 0));
        gate.receiver_added(words(0, 1, 0));
        assert!(gate.open(words(1, 1, 0)));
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
