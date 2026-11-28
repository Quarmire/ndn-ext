//! The receiving end of a link reads each stream record into a buffer an earlier record freed,
//! not a fresh one (the shape of ndf's `N2R` row at 8 KiB: a `Reliable` flood of messages that
//! the sender packs into frames of hundreds of KiB).
//!
//! A record of that size is a fresh allocation the allocator takes back from the process when it
//! is freed (glibc trims or unmaps it), and the next record faults every page of its buffer in
//! again: a million page faults and six seconds of system time in a five second run. The link
//! keeps the freed buffers of its records in a bounded pool ([`ndn_transport::FramePool`]) and
//! reads the next record into one; a record's buffer returns when the last handle of its frame is
//! dropped, which for a frame a checkpoint still lists is some time after the frame was read.
//!
//! So: every message arrives, in order, and the link took a fresh buffer only for the records
//! that were in flight at once.

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::{ChannelMode, EmitOptions, GetNotice, GetOptions, Items, Name, Select};

#[allow(dead_code)]
#[path = "../examples/common/pair.rs"]
mod pair;
#[allow(dead_code)]
#[path = "../examples/common/relay.rs"]
mod relay;

use relay::{Build, Mesh, Party, Runtimes, name};

/// Messages emitted and their size: several hundred frames of 350 KB or more at the packing the
/// sender reaches when it outruns the link. The buffers in use at once are the frames in flight
/// (a few dozen), so the flood must be many times that for a pool to show.
const MESSAGES: u64 = 30_000;
const SIZE: usize = 8 * 1_024;
/// Octets of idle record buffers a link keeps at most (side.rs `RECORD_POOL_BYTES`).
const POOL_BUDGET: u64 = 8 * 1_024 * 1_024;

fn live(party: &Party) -> Items {
    party
        .heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .expect("a member of the space")
}

async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "gave up waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_stream_reads_its_records_into_buffers_it_already_has() {
    let mesh = Mesh::new(&Runtimes::current(), 1, false, Build::default()).await;
    let receiver = &mesh.receivers[0];
    let mut items = live(receiver);
    let here = tokio::runtime::Handle::current();
    let info = Mesh::ask_in(
        &here,
        &receiver.node,
        &mesh.sender.node,
        ChannelMode::Reliable,
    )
    .await;
    eventually("HELLO", || items.hello_seen()).await;
    eventually("the route stands at the sender's forwarder", || {
        mesh.sender
            .site
            .engine
            .side()
            .sinks(ndn_engine::side::SideId(info.channel))
            == 1
    })
    .await;

    let path = name("/bench/pool");
    let emit = async {
        for i in 0..MESSAGES {
            let mut message = vec![0u8; SIZE];
            message[..8].copy_from_slice(&i.to_be_bytes());
            mesh.sender
                .heap
                .emit(&path, Bytes::from(message), EmitOptions::reliable())
                .await
                .expect("the sender is a writer");
        }
    };
    let link = &mesh.joined()[0];
    let receive = async {
        let mut next = 0u64;
        let mut notices = Vec::new();
        let mut peak_idle = 0u64;
        while next < MESSAGES {
            match tokio::time::timeout(Duration::from_secs(10), items.next()).await {
                Ok(Some(Ok(got))) => {
                    let seq = u64::from_be_bytes(got.bytes[..8].try_into().unwrap());
                    assert_eq!(seq, next, "message {next} was expected, {seq} came");
                    next += 1;
                    if next.is_multiple_of(64) {
                        let idle = link
                            .a
                            .side_stats()
                            .record_idle_bytes
                            .max(link.b.side_stats().record_idle_bytes);
                        peak_idle = peak_idle.max(idle);
                    }
                }
                Ok(Some(Err(notice @ GetNotice::Lagged { .. }))) => {
                    notices.push(format!("{notice:?}"));
                    break;
                }
                Ok(Some(Err(other))) => notices.push(format!("{other:?}")),
                Ok(None) | Err(_) => break,
            }
        }
        (next, notices, peak_idle)
    };
    let ((), (got, notices, peak_idle)) = tokio::time::timeout(Duration::from_secs(180), async {
        tokio::join!(emit, receive)
    })
    .await
    .expect("the flood and its receiver finished");

    let (a, b) = (link.a.side_stats(), link.b.side_stats());
    let read = if a.stream_rx_frames > b.stream_rx_frames {
        a
    } else {
        b
    };
    eprintln!("the link that read the stream: {read:?}");
    assert!(notices.is_empty(), "the consumer was told: {notices:?}");
    assert_eq!(got, MESSAGES, "messages delivered in order");
    assert!(
        read.record_buffers >= 100,
        "the flood should have made many records of 32 KiB or more: {read:?}"
    );
    // A record's buffer returns when the heap lets go of its frame (after the checkpoint that
    // lists it). Frames differ in length, and a buffer serves a record only when it is at least
    // as long (and at most twice), so a record sometimes finds no fitting buffer and takes a
    // fresh one: about a third to two fifths of them in this flood. A link that pools nothing,
    // or whose buffers never come back, reuses none: a third is the floor.
    assert!(
        read.record_buffers_reused * 3 >= read.record_buffers,
        "only {} of {} records of 32 KiB or more were read into a buffer an earlier record \
         freed: {read:?}",
        read.record_buffers_reused,
        read.record_buffers
    );
    // The pool is a bounded cache: never more idle than the budget, and empty once the stream
    // is quiet (the heap lets go of the last frames after their checkpoint, and the link's
    // sweep frees what no record has used since).
    assert!(
        peak_idle <= POOL_BUDGET,
        "{peak_idle} octets of idle record buffers, over the {POOL_BUDGET} the link keeps: {read:?}"
    );
    eventually("the idle record buffers are freed", || {
        link.a.side_stats().record_idle_bytes == 0 && link.b.side_stats().record_idle_bytes == 0
    })
    .await;
}
