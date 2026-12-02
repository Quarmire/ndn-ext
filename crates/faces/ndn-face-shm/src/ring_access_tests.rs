//! Who may attach to a ring and as what (SHAPES-RING §5.3 items 4 and 5): the user check on every
//! connection (`SO_PEERCRED`), the relay slot and its proof, one relay at a time. A child module of
//! [`broadcast`](super): it drives the hand-over of one connection directly, on a socket pair, so a
//! reader of "another user" can be made without a second user.

use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

fn me() -> u32 {
    unsafe { libc::geteuid() }
}

/// What a client of the hand-over saw.
struct Seen {
    /// The owner's side's outcome.
    outcome: Result<(), Handover>,
    /// What the owner wrote to the client, apart from the descriptors.
    wrote: Vec<u8>,
    /// The descriptors it was handed, kept so the reader stays in place while the test looks.
    _fds: Vec<std::os::fd::OwnedFd>,
}

/// Run one hand-over, the owner serving as user `owner`, for a client that sends `ask` and then
/// (when `relay_proof` is given) answers the relay challenge with it, as a client whose owner is
/// this process.
fn drive(
    ring: &Arc<BroadcastWriter>,
    access: &RingAccess,
    owner: u32,
    ask: u8,
    relay_proof: Option<&ShmToken>,
) -> Seen {
    // SAFETY: getpid has no arguments and cannot fail.
    drive_as(ring, access, owner, ask, relay_proof, unsafe {
        libc::getpid()
    })
}

/// [`drive`] for a client that believes the owner is process `owner_pid` (what `SO_PEERCRED` told it
/// of the other end of its connection): a process that relays bytes to the real owner is a different
/// pid from the owner's.
fn drive_as(
    ring: &Arc<BroadcastWriter>,
    access: &RingAccess,
    owner: u32,
    ask: u8,
    relay_proof: Option<&ShmToken>,
    owner_pid: i32,
) -> Seen {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (r, a) = (Arc::clone(ring), access.clone());
    let serving = std::thread::spawn(move || hand_over(&mut server, &r, &a, owner));
    client.write_all(&[ask]).unwrap();
    let mut status = [0u8; 1];
    client.read_exact(&mut status).unwrap();
    let mut wrote = vec![status[0]];
    let mut fds = Vec::new();
    if status[0] == GO_ON {
        if let Some(proof) = relay_proof {
            // The client runs the relay authentication as the ring's forwarder.
            let ctx = relay_ctx(owner_pid, unsafe { libc::getpid() });
            if !super::super::auth_client_over_ctx(&mut client, proof, &ctx).unwrap() {
                // Its own check failed: it leaves.
                drop(client);
                return Seen {
                    outcome: serving.join().unwrap(),
                    wrote,
                    _fds: fds,
                };
            }
        }
        fds = super::super::recv_fds(client.as_raw_fd(), BCAST_FDS).unwrap();
    }
    // The owner closes its end when it is done.
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest);
    wrote.extend(rest);
    Seen {
        outcome: serving.join().unwrap(),
        wrote,
        _fds: fds,
    }
}

/// The reason text of a refusal frame (`REFUSAL`, length, text) at `at` in what the owner wrote.
fn reason(wrote: &[u8], at: usize) -> String {
    assert_eq!(wrote[at], REFUSAL, "a refusal frame, got {wrote:02x?}");
    let n = wrote[at + 1] as usize;
    String::from_utf8_lossy(&wrote[at + 2..at + 2 + n]).into_owned()
}

fn ring() -> Arc<BroadcastWriter> {
    Arc::new(BroadcastWriter::create(8, 64, 4).unwrap())
}

#[test]
fn a_reader_of_another_user_is_told_why_and_given_nothing_whatever_it_proved() {
    let w = ring();
    // The ring serves "uid owner"; this process is another user (the connection is authorized: it
    // proved the capability before the hand-over began, which is what reaches `hand_over`).
    let owner = me() + 1;
    let s = drive(
        &w,
        &RingAccess::default(),
        owner,
        RingRole::Audience.code(),
        None,
    );
    let why = reason(&s.wrote, 0);
    assert!(
        why.contains(&format!("ring attach by uid {} refused", me()))
            && why.contains(&format!("serves uid {owner} only"))
            && why.contains("run the reader as the same user"),
        "the refusal names both users and what to do: {why}"
    );
    assert!(matches!(s.outcome, Err(Handover::Failed(_))));
    assert_eq!(w.consumer_count(), 0, "no place was made for it");
    assert_eq!(w.attaches(), 0);
}

#[test]
fn the_owners_own_user_is_served_with_no_list() {
    let w = ring();
    let s = drive(
        &w,
        &RingAccess::default(),
        me(),
        RingRole::Audience.code(),
        None,
    );
    assert_eq!(s.wrote.first(), Some(&GO_ON));
    assert!(s.outcome.is_ok());
    assert_eq!(w.consumer_count(), 1);
}

/// The holder's witness attaches over the handshake as an audience reader the owner does not count
/// as an attach: the writer's welcome gate reads the count as "a receiver came".
#[test]
fn a_witness_is_given_a_place_and_is_not_counted_as_an_attach() {
    let w = ring();
    let s = drive(
        &w,
        &RingAccess::default(),
        me(),
        RingRole::Witness.code(),
        None,
    );
    assert_eq!(s.wrote.first(), Some(&GO_ON));
    assert!(s.outcome.is_ok());
    assert_eq!(w.consumer_count(), 1, "it has a reader's place");
    assert_eq!(w.attaches(), 0, "and is no receiver that came");
    let audience = drive(
        &w,
        &RingAccess::default(),
        me(),
        RingRole::Audience.code(),
        None,
    );
    assert!(audience.outcome.is_ok());
    assert_eq!(w.attaches(), 1, "an audience reader is counted");
}

#[test]
fn a_role_the_owner_does_not_know_is_refused_before_a_place_is_made() {
    let w = ring();
    let s = drive(&w, &RingAccess::default(), me(), 9, None);
    assert!(reason(&s.wrote, 0).contains("role 9"));
    assert_eq!(w.consumer_count(), 0);
}

#[test]
fn a_relay_request_with_no_relay_secret_on_the_ring_is_refused_saying_so() {
    let w = ring();
    let s = drive(
        &w,
        &RingAccess::default(),
        me(),
        RingRole::Relay.code(),
        None,
    );
    let why = reason(&s.wrote, 0);
    assert!(
        why.contains("no relay slot") && why.contains("audience reader"),
        "{why}"
    );
    assert_eq!(w.consumer_count(), 0);
}

#[test]
fn the_relay_slot_goes_to_the_reader_that_proves_the_relay_secret() {
    let w = ring();
    let relay = [7u8; 32];
    let access = RingAccess { relay: Some(relay) };
    let s = drive(&w, &access, me(), RingRole::Relay.code(), Some(&relay));
    assert!(s.outcome.is_ok(), "the right secret is served");
    assert_eq!(w.consumer_count(), 1);
}

#[test]
fn a_reader_that_cannot_prove_the_relay_secret_is_refused_and_counted_and_holds_no_slot() {
    let w = ring();
    let access = RingAccess {
        relay: Some([7u8; 32]),
    };
    // The client holds another relay secret: it sees the owner's proof fail and leaves.
    let s = drive(&w, &access, me(), RingRole::Relay.code(), Some(&[8u8; 32]));
    assert!(
        matches!(s.outcome, Err(Handover::NotRelay(_))),
        "a failed relay proof is counted against the process like a wrong capability"
    );
    assert_eq!(w.consumer_count(), 0, "no slot, relay or other");
    // The audience is untouched: the same process may still attend as an audience reader.
    let ok = drive(&w, &access, me(), RingRole::Audience.code(), None);
    assert!(ok.outcome.is_ok());
    assert_eq!(w.consumer_count(), 1);
}

/// A proof taken from one honest relay authentication and replayed to a fresh one does not pass: the
/// owner's challenge is fresh each time, so what the client signed once signs nothing again.
#[test]
fn a_recorded_relay_proof_replayed_to_a_fresh_connection_fails() {
    let key = [3u8; 32];
    // An honest exchange, recording what the client sent.
    let (mut server, mut client) = UnixStream::pair().unwrap();
    let serving = std::thread::spawn(move || {
        super::super::auth_server_over(&mut server, &key).unwrap();
    });
    let nc = [0x11u8; 32];
    client.write_all(&nc).unwrap();
    let (mut ns, mut proof_s) = ([0u8; 32], [0u8; 32]);
    client.read_exact(&mut ns).unwrap();
    client.read_exact(&mut proof_s).unwrap();
    let proof_c = super::super::auth_mac(&key, b'C', &nc, &ns);
    client.write_all(&proof_c).unwrap();
    serving.join().unwrap();
    // The attacker replays the same nonce and the same proof to a fresh connection.
    let (mut server, mut attacker) = UnixStream::pair().unwrap();
    let serving = std::thread::spawn(move || super::super::auth_server_over(&mut server, &key));
    attacker.write_all(&nc).unwrap();
    let (mut ns2, mut _p) = ([0u8; 32], [0u8; 32]);
    attacker.read_exact(&mut ns2).unwrap();
    attacker.read_exact(&mut _p).unwrap();
    assert_ne!(ns, ns2, "the owner's challenge is fresh");
    attacker.write_all(&proof_c).unwrap();
    assert!(
        matches!(serving.join().unwrap(), Ok(super::super::Auth::Wrong)),
        "a replayed proof is wrong"
    );
}

#[test]
fn only_one_reader_holds_the_relay_slot_and_it_frees_when_that_reader_leaves() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    let first = w.register_consumer_as(RingRole::Relay, None).unwrap();
    match w.register_consumer_as(RingRole::Relay, None) {
        Err(ShmError::Refused(why)) => assert!(
            why.contains("relay slot is taken by another forwarder")
                && why.contains("one forwarder per ring"),
            "{why}"
        ),
        other => panic!(
            "a second relay was given a place: {:?}",
            other.map(|f| f.idx)
        ),
    }
    // Audience readers are not limited by it.
    let audience = w.register_consumer().unwrap();
    drop((first, audience));
    assert!(
        w.register_consumer_as(RingRole::Relay, None).is_ok(),
        "the slot is free again once its reader has left"
    );
}

/// **F7 (Medium).** The relay proof is bound to the two processes. A process that relays bytes
/// between a forwarder and the ring's owner is a third pid: the owner's proof (computed for the pids
/// it sees, the relay's and its own) does not verify at the forwarder, which believes its peer is the
/// relay. So a same-user process that sits at the ring's socket path and forwards cannot pass the
/// owner's relay slot to itself.
#[test]
fn a_relay_proof_forwarded_through_a_third_process_does_not_verify() {
    let w = ring();
    let relay = [7u8; 32];
    let access = RingAccess { relay: Some(relay) };
    // The forwarder believes its peer is process `me + 1` (the relay), the owner sees `me`.
    let s = drive_as(
        &w,
        &access,
        me(),
        RingRole::Relay.code(),
        Some(&relay),
        unsafe { libc::getpid() } + 1,
    );
    assert!(
        matches!(s.outcome, Err(Handover::NotRelay(_))),
        "a proof computed through another process is wrong"
    );
    assert_eq!(w.consumer_count(), 0, "the relay slot was not given");
    assert_ne!(
        relay_ctx(1, 2),
        relay_ctx(3, 2),
        "the owner's pid is in the context"
    );
    assert_ne!(
        relay_ctx(1, 2),
        relay_ctx(1, 3),
        "the client's pid is in the context"
    );
}

/// A forwarder of another user, holding both secrets, is refused before any place is made and
/// before the relay proof runs: it takes no place, and the relay slot stays free for the owner's own
/// forwarder. A second user cannot be made without root, so the owner's uid is set to another one,
/// which is what the owner's `SO_PEERCRED` check compares against.
#[test]
fn a_forwarder_on_another_uid_cannot_reach_the_ring() {
    let w = ring();
    let secret = [7u8; 32];
    let access = RingAccess {
        relay: Some(secret),
    };
    let owner = me() + 1;
    let s = drive(&w, &access, owner, RingRole::Relay.code(), Some(&secret));
    let why = reason(&s.wrote, 0);
    assert!(
        why.contains(&format!("ring attach by uid {} refused", me()))
            && why.contains(&format!("serves uid {owner} only")),
        "the refusal names both users: {why}"
    );
    assert!(matches!(s.outcome, Err(Handover::Failed(_))));
    assert_eq!(w.consumer_count(), 0, "no place was made for it");
    assert!(!w.relay_attached(), "and it holds no relay slot");
    assert_eq!(w.relay_epoch(), 0, "the slot was never granted");
    // The owner's own forwarder still gets the slot.
    let ok = drive(&w, &access, me(), RingRole::Relay.code(), Some(&secret));
    assert!(ok.outcome.is_ok(), "the owner's user holds the slot");
    assert!(w.relay_attached());
}

/// **F10 (Low–Medium).** A holder of the audience secret could attach every place and shut the
/// forwarder out: a ring with a relay slot keeps the last place for it.
#[test]
fn an_audience_reader_cannot_take_the_place_kept_for_the_relay() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    w.reserve_relay_slot();
    let held: Vec<_> = (0..3).map(|_| w.register_consumer().unwrap()).collect();
    match w.register_consumer() {
        Err(ShmError::Refused(why)) => assert!(
            why.contains("kept for the relay forwarder"),
            "the refusal says why: {why}"
        ),
        other => panic!(
            "a fourth audience reader took the relay's place: {:?}",
            other.map(|f| f.idx)
        ),
    }
    assert!(
        w.register_consumer_as(RingRole::Relay, None).is_ok(),
        "the relay still has its place"
    );
    drop(held);
}

/// **F10.** The liveness link cannot be reopened through `/proc` by another process of the user and
/// held, which would keep a dead reader's place (and the relay slot) for ever.
#[test]
fn a_readers_liveness_link_cannot_be_reopened_through_proc_and_a_dead_readers_place_frees() {
    let w = BroadcastWriter::create(8, 64, 4).unwrap();
    let fds = w.register_consumer().unwrap();
    let path = format!("/proc/self/fd/{}", fds.pipe.as_raw_fd());
    match std::fs::OpenOptions::new().read(true).open(&path) {
        Err(e) => assert_eq!(e.raw_os_error(), Some(libc::ENXIO), "{e}"),
        Ok(ghost) => panic!(
            "the reader's liveness link was reopened through {path}: {ghost:?}; a process that \
             holds that duplicate keeps the reader's place after it has died"
        ),
    }
    assert_eq!(w.consumer_count(), 1);
    drop(fds);
    assert_eq!(
        w.consumer_count(),
        0,
        "a reader that has gone frees its place"
    );
}

/// **F12 (Low).** A hostile writer chooses the ring's geometry in a header the reader reads: slot
/// counts and sizes over what any ring of this carrier needs are refused, not spun through or
/// allocated.
#[tokio::test(flavor = "current_thread")]
async fn a_reader_refuses_a_ring_header_with_a_geometry_no_carrier_ring_has() {
    // 100,000 slots of one octet: a small map, but a look would spin through millions of slots.
    let w = BroadcastWriter::create(100_000, 1, 2).unwrap();
    let fds = w.register_consumer().unwrap();
    assert!(
        matches!(BroadcastReader::from_fds(fds), Err(ShmError::InvalidMagic)),
        "a header with 100,000 slots is not a ring of this carrier"
    );
    assert!(bcast_data_size(u32::MAX, u32::MAX) > BCAST_MAX_MAP);
}
