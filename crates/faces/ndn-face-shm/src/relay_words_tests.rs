//! The relay slot's page words (SHAPES-RING §5.4, §5.5): `keeps`, `sink_limit`, the unsub count and
//! the datagram hold, written by the relay reader in its own page and read by the writer from the
//! relay slot alone. A child module of [`broadcast`](super): it reaches the registry page.

use super::relay_words::{BCAST_OFF_DGRAM_HOLD, BCAST_OFF_DGRAM_HOLD_AT};
use super::*;

fn reader(w: &BroadcastWriter, role: RingRole) -> BroadcastReader {
    BroadcastReader::from_fds(w.register_consumer_as(role, None).unwrap()).unwrap()
}

/// The counter of the room eventfd, read and zeroed (0 when nothing was written since).
fn room_counter(w: &BroadcastWriter) -> u64 {
    let mut b = [0u8; 8];
    // SAFETY: a non-blocking read of 8 octets from the writer's own eventfd into a buffer of 8.
    let n = unsafe { libc::read(w.room.as_raw_fd(), b.as_mut_ptr().cast(), 8) };
    if n == 8 { u64::from_ne_bytes(b) } else { 0 }
}

#[tokio::test(flavor = "current_thread")]
async fn the_writer_reads_the_relay_slots_words_and_no_other_readers() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    assert!(!w.relay_attached());
    assert_eq!(
        (w.relay_keeps(), w.relay_unsubs(), w.relay_sink_limit()),
        (0, 0, 0)
    );
    let relay = reader(&w, RingRole::Relay);
    let audience = reader(&w, RingRole::Audience);
    assert!(w.relay_attached());

    for _ in 0..3 {
        relay.note_keep();
    }
    relay.note_unsub();
    relay.set_sink_limit(1150);
    assert_eq!(
        (w.relay_keeps(), w.relay_unsubs(), w.relay_sink_limit()),
        (3, 1, 1150),
        "the writer reads what the relay reader wrote in its page"
    );

    // An audience reader writes the same words in its own page: the writer never reads them.
    for _ in 0..5 {
        audience.note_keep();
    }
    audience.note_unsub();
    audience.set_sink_limit(77);
    assert_eq!(
        (w.relay_keeps(), w.relay_unsubs(), w.relay_sink_limit()),
        (3, 1, 1150),
        "only the relay slot's words count"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_hold_from_an_audience_reader_is_ignored() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    let audience = reader(&w, RingRole::Audience);
    audience.set_datagram_hold(true);
    assert!(
        !w.relay_datagram_held(),
        "no relay slot is held: an audience reader's hold paces nobody"
    );
    let relay = reader(&w, RingRole::Relay);
    assert!(!w.relay_datagram_held(), "the relay has declared nothing");
    audience.set_datagram_hold(true);
    assert!(!w.relay_datagram_held());
    relay.set_datagram_hold(true);
    assert!(
        w.relay_datagram_held(),
        "the relay slot's own hold is honoured"
    );
    relay.set_datagram_hold(false);
    assert!(!w.relay_datagram_held());
}

#[tokio::test(flavor = "current_thread")]
async fn a_stale_hold_is_ignored_after_two_seconds() {
    assert_eq!(
        RingTiming::default().hold_fresh,
        Duration::from_secs(2),
        "the freshness bound of a hold is 2 s"
    );
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    let relay = reader(&w, RingRole::Relay);
    relay.set_datagram_hold(true);
    assert!(w.relay_datagram_held());

    let at = |ns: u64| {
        relay
            .entry64(BCAST_OFF_DGRAM_HOLD_AT)
            .store(ns, Ordering::Release)
    };
    let two = Duration::from_secs(2).as_nanos() as u64;
    at(mono_ns() - two / 2);
    assert!(w.relay_datagram_held(), "a hold of one second is fresh");
    at(mono_ns() - two - 100_000_000);
    assert!(
        !w.relay_datagram_held(),
        "a hold stamped 2.1 s ago is stale and ignored: the lane laps instead"
    );
    at(mono_ns() + 5_000_000_000);
    assert!(
        !w.relay_datagram_held(),
        "a stamp in the future is stale, never a hold for ever"
    );
    at(u64::MAX);
    assert!(!w.relay_datagram_held(), "u64::MAX is no hold for ever");
    // The word is still set; a refresh makes it fresh again.
    assert_eq!(
        relay.entry32(BCAST_OFF_DGRAM_HOLD).load(Ordering::Acquire),
        1
    );
    relay.set_datagram_hold(true);
    assert!(w.relay_datagram_held());
}

#[tokio::test(flavor = "current_thread")]
async fn the_hold_clearing_writes_the_room_eventfd_once_and_setting_it_writes_nothing() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    let relay = reader(&w, RingRole::Relay);
    assert_eq!(room_counter(&w), 0);
    relay.set_datagram_hold(true);
    relay.set_datagram_hold(true);
    assert_eq!(
        room_counter(&w),
        0,
        "setting or refreshing a hold makes no write"
    );
    relay.set_datagram_hold(false);
    assert_eq!(
        room_counter(&w),
        1,
        "the hold clearing is one write to the room eventfd"
    );
    relay.set_datagram_hold(false);
    assert_eq!(
        room_counter(&w),
        0,
        "clearing a hold that is not set writes nothing: a Keep per 5 s must not wake the carrier"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_stream_hold_and_the_datagram_hold_are_two_words() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    let relay = reader(&w, RingRole::Relay);
    relay.declare_hold();
    assert!(
        !w.relay_datagram_held(),
        "a declared stream wait is not a datagram hold"
    );
    relay.set_datagram_hold(true);
    relay.clear_hold();
    assert!(
        w.relay_datagram_held(),
        "ending the stream wait does not end the datagram hold"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn attaches_count_audience_readers_and_a_new_relay_is_a_new_epoch_with_fresh_words() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    assert_eq!((w.attaches(), w.relay_epoch()), (0, 0));
    let first = reader(&w, RingRole::Relay);
    assert_eq!(w.attaches(), 0, "the forwarder is not an audience reader");
    assert_eq!(w.relay_epoch(), 1);
    first.note_keep();
    assert_eq!(w.relay_keeps(), 1);
    let _a = reader(&w, RingRole::Audience);
    assert_eq!(w.attaches(), 1);

    drop(first);
    w.watchdog_tick(); // drops the reader that left
    assert!(!w.relay_attached());
    assert_eq!(w.relay_keeps(), 0, "no relay in place: no words");
    let second = reader(&w, RingRole::Relay);
    assert_eq!(w.relay_epoch(), 2, "the slot was granted again");
    assert_eq!(
        w.relay_keeps(),
        0,
        "the new forwarder's page starts at zero: a gate compares it within one epoch"
    );
    second.note_keep();
    assert_eq!(w.relay_keeps(), 1);
}

/// **Review F9.** An audience reader holds the room eventfd too and can write it in a loop: the
/// waiter at the relay's hold wakes, looks, finds the hold still set and waits again. It must apply
/// the reader's own guard (64 empty wakes in 10 ms, then a 1 ms poll for 100 ms), so the flood costs
/// it about 1,500 looks a second at most (64 and 100 in each 110 ms) and not one per write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_flooding_the_room_eventfd_costs_the_datagram_waiter_at_most_a_thousand_looks_a_second()
 {
    let w = std::sync::Arc::new(BroadcastWriter::create(8, 64, 4).unwrap());
    let relay = reader(&w, RingRole::Relay);
    let _audience = reader(&w, RingRole::Audience);
    relay.set_datagram_hold(true);
    let waiting = {
        let w = std::sync::Arc::clone(&w);
        tokio::spawn(async move { w.datagram_room().await })
    };
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let flood = {
        let (stop, w) = (std::sync::Arc::clone(&stop), std::sync::Arc::clone(&w));
        std::thread::spawn(move || {
            let one = 1u64.to_ne_bytes();
            while !stop.load(Ordering::Relaxed) {
                // What an audience reader does with the room eventfd it was handed.
                unsafe { libc::write(w.room.as_raw_fd(), one.as_ptr().cast(), 8) };
            }
        })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    stop.store(true, Ordering::Relaxed);
    flood.join().unwrap();
    let looks = w.datagram_room_looks();
    assert!(
        looks <= 2_000,
        "a flood of room writes cost the waiter {looks} looks in a second ({} of them wakes that \
         found the hold set); the guard bounds it near 1,500",
        w.datagram_room_spurious_wakes()
    );
    assert!(!waiting.is_finished(), "the hold is still set: it waits");
    // The guard does not cost the real wake: the hold clearing still ends the wait, within a poll.
    relay.set_datagram_hold(false);
    tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("the hold clearing wakes the waiter")
        .unwrap();
}
