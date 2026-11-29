// ===========================================================================
// The relay slot's page words (SHAPES-RING §5.4, §5.5, stage 3).
//
// The forwarder that holds a ring's relay slot is a source face of the side table, which cannot hand
// the author a refusal for a write into a lossy lane. It tells the author in **words in its own
// registry page**, which the writer maps read-only. Entry offsets (the entry is one cache line,
// after the 64-octet header; offsets 0 to 31 are stage 1 and stage 2's `parked`, `hold`, `cursor`,
// `parked_at` and `hold_at`):
//
//   *  32  keeps          u64  `Keep`s that reached the route's source over the ring (a counter,
//                              only ever advanced by this reader; the author's `receiver_added`
//                              gate waits for it to move, §4.3);
//   *  40  sink_limit     u32  `SideTable::datagram_limit(id)` after each install and `Keep`: the
//                              datagram size every sink takes (0: not told);
//   *  44  dgram_hold     u32  1 while no sink of the route has room for a datagram (§5.5);
//   *  48  unsubs         u64  `Unsub`s that reached the route's source;
//   *  56  dgram_hold_at  u64  the monotonic nanosecond `dgram_hold` was last set.
//
// **Why the datagram hold is a word of its own and does not share `hold`/`hold_at` (offsets 4 and
// 24).** The stream lane's `hold` says "I am waiting on a sink for a stream frame I hold: do not run
// the demotion clock on me" (§3.5): it *extends the bound the writer waits for this reader*, and it
// is set and refreshed by the wait itself. The datagram hold says "no sink has room for a datagram:
// do not send one" (§5.5): it *paces the writer's datagram sends*, and it is set when a frame is
// dropped and cleared when room returns, which has nothing to do with whether a stream frame is
// waiting. One word could not say both: a stream wait would pace the datagram lane although a sink
// had room for datagrams, and a datagram hold would extend the stream demotion bound for a forwarder
// that is not waiting on any stream frame; clearing the one would clear the other. They are set by
// different events, read by different code, and cleared by different events.
//
// **Only the relay slot's words are read.** The writer finds the consumer that holds the relay slot
// and reads its page; an audience reader writes the same offsets in its own page (the layout is the
// same for every reader) and the writer never looks at them. The hold is honoured only while it is
// set and its stamp is younger than the freshness bound ([`RingTiming::hold_fresh`], 2 s) on the
// monotonic clock all processes of the host share; a stamp in the future is stale (so `u64::MAX` is
// not a hold for ever), and a stale hold is ignored: the lane laps instead.
//
// The room eventfd (the one the stream lane's writer waits on) is written once when the hold
// **clears** (set to zero while it was set) and never when it is set, refreshed, or cleared when it
// was not set: a forwarder that tells the author "room" on every `Keep` costs the writer no wake.
// ===========================================================================

use super::*;

pub(super) const BCAST_OFF_KEEPS: usize = 32; // within a REG entry: u64
pub(super) const BCAST_OFF_SINK_LIMIT: usize = 40; // u32
pub(super) const BCAST_OFF_DGRAM_HOLD: usize = 44; // u32
pub(super) const BCAST_OFF_UNSUBS: usize = 48; // u64
pub(super) const BCAST_OFF_DGRAM_HOLD_AT: usize = 56; // u64, monotonic ns

impl Consumer {
    /// Whether the datagram hold of this reader's page is set and younger than `fresh` at `now_ns`.
    /// A stamp in the future is stale.
    fn datagram_hold_fresh(&self, now_ns: u64, fresh: Duration) -> bool {
        if self.word32(BCAST_OFF_DGRAM_HOLD).load(Ordering::Acquire) == 0 {
            return false;
        }
        let at = self.word64(BCAST_OFF_DGRAM_HOLD_AT).load(Ordering::Acquire);
        now_ns
            .checked_sub(at)
            .is_some_and(|age| age < fresh.as_nanos() as u64)
    }
}

// ---------------------------------------------------------------------------------------------
// The reader's side: the words the relay reader writes in its own page.
// ---------------------------------------------------------------------------------------------

impl BroadcastReader {
    /// A `Keep` reached the route's source over this ring: advance `keeps`.
    pub fn note_keep(&self) {
        self.entry64(BCAST_OFF_KEEPS).fetch_add(1, Ordering::AcqRel);
    }

    /// An `Unsub` reached the route's source over this ring: count it.
    pub fn note_unsub(&self) {
        self.entry64(BCAST_OFF_UNSUBS)
            .fetch_add(1, Ordering::AcqRel);
    }

    /// Say the datagram size the route's sinks take (`SideTable::datagram_limit`); 0 is not told.
    pub fn set_sink_limit(&self, limit: u32) {
        self.entry32(BCAST_OFF_SINK_LIMIT)
            .store(limit, Ordering::Release);
    }

    /// Set (and refresh) or clear the datagram hold: no sink of the route has room for a datagram.
    /// Setting stamps the monotonic clock and writes nothing else; **clearing a hold that was set**
    /// is one write to the ring's room eventfd, which wakes the writer's carrier. Only the relay
    /// slot's hold is honoured by the writer.
    pub fn set_datagram_hold(&self, hold: bool) {
        if hold {
            self.entry64(BCAST_OFF_DGRAM_HOLD_AT)
                .store(mono_ns(), Ordering::Release);
            self.entry32(BCAST_OFF_DGRAM_HOLD)
                .store(1, Ordering::Release);
        } else if self.entry32(BCAST_OFF_DGRAM_HOLD).swap(0, Ordering::AcqRel) != 0 {
            let one = 1u64.to_ne_bytes();
            // SAFETY: a write of 8 octets from a buffer of 8 to the room eventfd this reader owns.
            unsafe { libc::write(self.room_tx.as_raw_fd(), one.as_ptr().cast(), 8) };
        }
    }

    /// `Keep`s this reader has noted (its own word).
    pub fn keeps(&self) -> u64 {
        self.entry64(BCAST_OFF_KEEPS).load(Ordering::Acquire)
    }

    /// `Unsub`s this reader has counted (its own word).
    pub fn unsubs(&self) -> u64 {
        self.entry64(BCAST_OFF_UNSUBS).load(Ordering::Acquire)
    }

    /// The sink limit this reader last said (its own word).
    pub fn sink_limit(&self) -> u32 {
        self.entry32(BCAST_OFF_SINK_LIMIT).load(Ordering::Acquire)
    }

    /// Whether this reader's datagram hold is set (its own word, whatever its age).
    pub fn datagram_hold(&self) -> bool {
        self.entry32(BCAST_OFF_DGRAM_HOLD).load(Ordering::Acquire) != 0
    }
}

// ---------------------------------------------------------------------------------------------
// The writer's side: what it reads of the relay slot's page, and of no other.
// ---------------------------------------------------------------------------------------------

impl BroadcastWriter {
    /// Run `f` on the consumer that holds the relay slot, if one is in place.
    fn with_relay<T>(&self, f: impl FnOnce(&Consumer) -> T) -> Option<T> {
        let st = self.state();
        st.consumers
            .iter()
            .find(|c| c.role == RingRole::Relay)
            .map(f)
    }

    /// Whether a forwarder holds the relay slot now (a reader that has left is not counted).
    pub fn relay_attached(&self) -> bool {
        self.with_relay(|c| !pipe_reader_gone(&c.pipe)) == Some(true)
    }

    /// How many times the relay slot was granted over the ring's life. A new forwarder's words
    /// start at zero, so a reader of them (a gate that waits for `keeps` to advance) compares them
    /// within one epoch.
    pub fn relay_epoch(&self) -> u64 {
        self.relay_slots.load(Ordering::Acquire)
    }

    /// `Keep`s the relay slot's forwarder has said reached the route's source; 0 with no relay.
    pub fn relay_keeps(&self) -> u64 {
        self.with_relay(|c| c.word64(BCAST_OFF_KEEPS).load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// `Unsub`s the relay slot's forwarder has counted; 0 with no relay.
    pub fn relay_unsubs(&self) -> u64 {
        self.with_relay(|c| c.word64(BCAST_OFF_UNSUBS).load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// The datagram size the relay slot's forwarder says its sinks take; 0 when it has not said, or
    /// there is no relay.
    pub fn relay_sink_limit(&self) -> u32 {
        self.with_relay(|c| c.word32(BCAST_OFF_SINK_LIMIT).load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// Whether the relay slot's forwarder declares a stream wait now (the stage 2 `hold` word, §3.5:
    /// set and younger than [`RingTiming::hold_fresh`], never from the future): the writer does not
    /// run its demotion clock on it. A diagnostic of what the writer's survey reads; ONLY the relay
    /// slot's declaration counts.
    pub fn relay_stream_wait_declared(&self) -> bool {
        let (now, fresh) = (mono_ns(), self.timing.hold_fresh);
        self.with_relay(|c| c.hold_fresh(now, fresh))
            .unwrap_or(false)
    }

    /// Whether the relay slot's forwarder holds the datagram lane: its hold is set and younger than
    /// [`RingTiming::hold_fresh`]. **Only the relay slot's word counts**: no audience reader's hold
    /// is read, and a stale or future-stamped hold is ignored.
    pub fn relay_datagram_held(&self) -> bool {
        let now = mono_ns();
        let fresh = self.timing.hold_fresh;
        self.with_relay(|c| c.datagram_hold_fresh(now, fresh))
            .unwrap_or(false)
    }

    /// Completes when the relay slot's datagram hold is not set: at once if it is not held, else
    /// when the forwarder clears it (the room eventfd fires), or when it has gone stale. The
    /// carrier's `on_ready`: a datagram refused for the hold waits here, then sends again.
    ///
    /// The room eventfd is the one the stream lane's wait uses: an edge on it is read here as "look
    /// again" and never as a fact, so a stream reader's write costs a look at one word and nothing
    /// else.
    pub async fn datagram_room(&self) {
        let mut guard = WakeGuard::default();
        let mut woke = false;
        loop {
            self.dgram_looks.fetch_add(1, Ordering::Relaxed);
            if !self.relay_datagram_held() {
                return;
            }
            if woke {
                // Woken, and still held: a wake that cleared nothing (a reader writing the room
                // eventfd for nothing counts toward the guard that the readers' wake uses).
                self.dgram_spurious.fetch_add(1, Ordering::Relaxed);
                guard.note_empty(Instant::now());
            }
            woke = false;
            if guard.polling(Instant::now()) {
                tokio::time::sleep(POLL_EVERY).await;
                continue;
            }
            match self.room_rx() {
                Ok(rx) => {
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
                Err(_) => tokio::time::sleep(RING_WATCHDOG).await,
            }
        }
    }

    /// Looks [`datagram_room`](Self::datagram_room) has made at the relay's datagram hold over the
    /// ring's life: one per wake or poll while a hold is set, so a flood of room writes shows here
    /// (bounded by the guard at about a thousand a second).
    pub fn datagram_room_looks(&self) -> u64 {
        self.dgram_looks.load(Ordering::Relaxed)
    }

    /// Wakes of [`datagram_room`](Self::datagram_room) that found the hold still set (a reader
    /// writing the room eventfd without clearing it); 64 in a row inside 10 ms turn the wait into
    /// a 1 ms poll for 100 ms.
    pub fn datagram_room_spurious_wakes(&self) -> u64 {
        self.dgram_spurious.load(Ordering::Relaxed)
    }
}
