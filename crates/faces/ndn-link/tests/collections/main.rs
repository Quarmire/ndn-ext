//! jl1–jl12 of ndn-rs join.md: collections over real links. Bob and Carol know only Alice's
//! laptop, and link with nobody else.

mod crossed;
mod devices;
mod old;
mod people;
mod recovered;
mod told;
mod world;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use ndn_app::EngineAppExt;
use ndn_channel::{Channels, Got, Items, Mode, Select};
use ndn_join::Role;
use ndn_notice::group_of;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Name, NameComponent};
use ndn_policy::PolicyId;
use ndn_surface::Surfaced;
use tokio::time::sleep;

use people::n;
use world::{Dev, LONG, Setup, World, keyword, until};

const SOON: Duration = Duration::from_secs(5);

async fn lets_in(by: &Dev, p: &PolicyId, person: &str, label: &'static str, role: Role) -> Dev {
    lets_in_with(by, p, person, label, role, Setup::default()).await
}

async fn lets_in_with(
    by: &Dev,
    p: &PolicyId,
    person: &str,
    label: &'static str,
    role: Role,
    setup: Setup,
) -> Dev {
    let dev = by.world.device_with(person, label, setup).await;
    dev.join(&by.code(p, role).await).await;
    dev
}

/// A name no version has, under `prefix`.
fn made_up(prefix: &str) -> Name {
    let object = n(prefix).append_component(keyword("obj")).append([9; 16]);
    object.append_component(NameComponent::new(162, Bytes::from_static(&[9; 32])))
}

fn newest(person: &str) -> Name {
    n(&format!("{person}/32=trust-context/32=metadata"))
}

/// Answer everything under `prefix` with a Data of its own making, which says whose it is.
async fn floods(dev: &Dev, prefix: &str) {
    let mine = dev.name().encode_to_tlv();
    dev.answer(n(prefix), move |i| {
        Some(DataBuilder::new((*i.name).clone(), &mine).sign_digest_sha256())
    })
    .await;
}

/// Which of `names` `asker` gets as made by the device of `from`.
async fn gets(asker: &Dev, from: &Dev, names: &[Name]) -> Vec<bool> {
    let asks = names.iter().map(|x| {
        let i = InterestBuilder::new(x.clone())
            .must_be_fresh()
            .lifetime(Duration::from_secs(2));
        async move {
            let got = asker.ask_with(from.key, i).await;
            got.is_ok_and(|w| {
                let made = Data::decode(w).unwrap();
                made.content().unwrap()[..] == from.name().encode_to_tlv()[..]
            })
        }
    });
    futures::future::join_all(asks).await
}

#[tokio::test(flavor = "multi_thread")]
async fn jl1_a_reader_hears_at_once() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Read).await;
    for i in 0..3 {
        sleep(Duration::from_secs(1)).await;
        let v = laptop.write(&p, &format!("{i}")).await;
        // Well below the time after which a group repeats itself.
        let took = bob.gets(&v, SOON).await;
        assert!(took < Duration::from_secs(2), "{took:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn jl2_guests_read_each_other_and_nothing_else() {
    guests_read_each_other(Setup::default()).await;
}

/// The codes and joins answer the links themselves.
#[tokio::test(flavor = "multi_thread")]
async fn jl2_the_same_with_the_joins_beside_the_links() {
    let setup = Setup {
        beside: true,
        ..Setup::default()
    };
    guests_read_each_other(setup).await;
}

async fn guests_read_each_other(setup: Setup) {
    let w = World::new().await;
    let lets_in = async |by: &Dev, p: &PolicyId, person: &str, label, role| {
        lets_in_with(by, p, person, label, role, setup).await
    };
    let laptop = w.device_with("/alice", "laptop", setup).await;
    let p = laptop.collection("photos", false).await;
    let mallory = lets_in(&laptop, &p, "/mallory", "d", Role::Write).await;
    let old = mallory.write(&p, "before").await;
    laptop.gets(&old, LONG).await;
    laptop.let_go(&p, "/mallory").await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let carol = lets_in(&laptop, &p, "/carol", "d", Role::Write).await;
    let (his, hers) = (bob.write(&p, "his").await, carol.write(&p, "hers").await);
    bob.gets(&hers, LONG).await;
    carol.gets(&his, LONG).await;
    bob.gets(&old, LONG).await;
    carol.gets(&old, LONG).await;
    // One whose name proves nothing, beside those whose names do.
    let erin = lets_in(&laptop, &p, "/erin", "d", Role::Write).await;
    let v = erin.write(&p, "Erin's").await;
    bob.gets(&v, LONG).await;
    erin.gets(&hers, LONG).await;
    laptop.gets(&v, LONG).await;

    let diary = carol.collection("diary", true).await;
    let secret = carol.write(&diary, "dear diary").await;
    assert!(carol.has(&secret).await);
    // By its exact name, over each of the two links on the way.
    assert!(
        laptop.ask(carol.key, secret.name()).await.is_err(),
        "nor does Alice, who let her in"
    );
    assert!(bob.ask(laptop.key, secret.name()).await.is_err());
    assert!(bob.ask(laptop.key, hers.name()).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn jl3_what_he_does_elsewhere_is_not_heard() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let heard = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&heard);
    laptop
        .answer(n("/bob/32=sync"), move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            None
        })
        .await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let own = bob.collection("own", true).await;
    for i in 0..3 {
        bob.write(&own, &format!("{i}")).await;
        sleep(Duration::from_millis(300)).await;
    }
    let group = group_of(&own).append_version(2).append("x");
    assert_eq!(heard.load(Ordering::SeqCst), 0, "by itself");
    assert!(bob.ask(laptop.key, &group).await.is_err());
    assert!(laptop.ask(bob.key, &group).await.is_err());
    assert_eq!(heard.load(Ordering::SeqCst), 0);
    // What is theirs together is heard as before.
    let v = bob.write(&p, "ours").await;
    laptop.gets(&v, SOON).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn jl4_a_reader_answers_for_herself() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let carol = lets_in(&laptop, &p, "/carol", "d", Role::Read).await;
    bob.serve_nothing();
    carol.serve_nothing();
    for prefix in ["/alice", "/bob", "/carol"] {
        floods(&bob, prefix).await;
        floods(&carol, prefix).await;
    }
    let names = [
        newest("/carol"),
        enc("/carol"),
        newest("/alice"),
        newest("/bob"),
        enc("/bob"),
        made_up("/carol"),
        made_up("/bob"),
        made_up("/alice"),
        policy_of(&p),
    ];
    let got = gets(&laptop, &carol, &names).await;
    let mut only = [false; 9];
    only[..2].fill(true);
    assert_eq!(got, only, "{names:?}");
}

/// The certificate of a key no person has.
fn enc(person: &str) -> Name {
    n(&format!("{person}/32=enc/KEY/0000000000000009/NDNCERT")).append_version(1)
}

fn policy_of(p: &PolicyId) -> Name {
    (p.prefix()).append_component(NameComponent::new(162, Bytes::from_static(&[5; 32])))
}

#[tokio::test(flavor = "multi_thread")]
async fn jl4_writers_and_the_owner_answer_for_themselves() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let _carol = lets_in(&laptop, &p, "/carol", "d", Role::Read).await;
    // And Bob has a collection of his own, which Alice joined and Carol is in.
    let q = bob.collection("his", false).await;
    let code = bob.code(&q, Role::Write).await;
    laptop.join(&code).await;
    bob.admit(&q, "/carol").await;
    until("Alice sees Carol in it", LONG, async || {
        let c = laptop.joins.surface().collection(&q.prefix());
        c.is_some_and(|c| c.writers.contains(&n("/carol")))
    })
    .await;

    bob.serve_nothing();
    for prefix in ["/alice", "/bob", "/carol"] {
        floods(&bob, prefix).await;
    }
    // She asks Bob, who writes in hers and owns the other.
    let names = [
        newest("/bob"),
        enc("/bob"),
        newest("/alice"),
        newest("/carol"),
        made_up("/alice"),
        policy_of(&p),
    ];
    let got = gets(&laptop, &bob, &names).await;
    assert_eq!(got, [true, true, false, false, false, false], "{names:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn jl4_the_owner_says_nothing_of_a_guest_s() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    laptop.serve_nothing();
    for prefix in ["/alice/32=trust-context", "/bob", "/carol/32=trust-context"] {
        floods(&laptop, prefix).await;
    }
    let names = [
        newest("/alice"),
        newest("/carol"),
        newest("/bob"),
        enc("/bob"),
    ];
    let got = gets(&bob, &laptop, &names).await;
    assert_eq!(got, [true, false, false, false], "{names:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn jl5_let_go() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let carol = lets_in(&laptop, &p, "/carol", "d", Role::Write).await;
    let knows = async |d: &Dev| {
        let gone = d.policy.removed(&p).await.unwrap();
        gone.iter().any(|x| d.name().has_prefix(x))
    };
    laptop.let_go(&p, "/bob").await;
    until("Bob knows", LONG, async || knows(&bob).await).await;
    until("his link closes", LONG, async || !laptop.linked(bob.key)).await;
    let v = laptop.write(&p, "without him").await;
    carol.gets(&v, LONG).await;
    assert!(!bob.has(&v).await);

    // Carol is away meanwhile.
    carol.links.set_online(false);
    until("away", LONG, async || !laptop.linked(carol.key)).await;
    laptop.let_go(&p, "/carol").await;
    carol.links.set_online(true);
    until("Carol knows", LONG, async || {
        if !laptop.linked(carol.key) {
            carol.dial_quietly(&laptop).await;
        }
        knows(&carol).await
    })
    .await;
    until("her link closes", LONG, async || !laptop.linked(carol.key)).await;
}

/// Who left the only collection the two shared and is let in again: he holds her namespace from the first time, so nothing
/// is adopted that would have the code's link made again.
#[tokio::test(flavor = "multi_thread")]
async fn who_left_and_joins_again_hears_at_once() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    bob.gets(&laptop.write(&p, "one").await, SOON).await;
    for round in ["two", "three"] {
        bob.joins.leave(&p).await.unwrap();
        until("apart", LONG, async || {
            !laptop.linked(bob.key) && !bob.linked(laptop.key)
        })
        .await;
        bob.join(&laptop.code(&p, Role::Write).await).await;
        bob.gets(&laptop.write(&p, round).await, SOON).await;
        laptop.gets(&bob.write(&p, round).await, SOON).await;
        let at_hers = laptop.links.report();
        let link = at_hers.links.iter().find(|l| l.key == Some(bob.key));
        assert_eq!(link.unwrap().device, Some(bob.name()), "who he is to her");
    }
    // The next code of hers finds a full link, which stays.
    let up = (laptop.face(bob.key), bob.face(laptop.key));
    let more = laptop.collection("letters", false).await;
    bob.join(&laptop.code(&more, Role::Write).await).await;
    bob.gets(&laptop.write(&more, "a letter").await, SOON).await;
    assert_eq!((laptop.face(bob.key), bob.face(laptop.key)), up);
}

/// Who is in one of her collections already joins another over a first contact, which shows her nothing of him and took
/// the place of the full link that came up at the same moment. It is made again as a full one: after the join, and also
/// when that fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_contact_of_somebody_let_in_before_becomes_a_full_link() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let first_contact = async || {
        for _ in 0..20 {
            laptop.links.set_online(false);
            until("apart", LONG, async || {
                !laptop.linked(bob.key) && !bob.linked(laptop.key)
            })
            .await;
            laptop.links.set_online(true);
            let routes = ndn_pair_code::introduction_prefixes(&laptop.name()).into();
            let dial = (bob.links).dial_first(laptop.name(), laptop.addr, LONG, routes);
            if dial.await.is_ok_and(|c| c.added.is_some()) {
                return;
            }
        }
        panic!("a full link was there first every time");
    };
    let full = async || {
        until("she knows who he is", SOON, async || {
            let at_hers = laptop.links.report();
            let link = at_hers.links.iter().find(|l| l.key == Some(bob.key));
            link.is_some_and(|l| l.device == Some(bob.name()))
        })
        .await;
    };
    let more = laptop.collection("letters", false).await;
    let code = laptop.code(&more, Role::Write).await;
    first_contact().await;
    bob.join(&code).await;
    full().await;
    bob.gets(&laptop.write(&more, "a letter").await, SOON).await;
    laptop.gets(&bob.write(&p, "a photo").await, SOON).await;

    let _open = laptop.code(&more, Role::Write).await;
    first_contact().await;
    bob.links.undial_by_key(laptop.key, "the join failed");
    full().await;
    laptop.gets(&bob.write(&p, "another").await, SOON).await;
}

/// After a restart it is the memory that dials the inviter. The memory forgets them as he leaves, and the link it made
/// ends all the same.
#[tokio::test(flavor = "multi_thread")]
async fn who_restarted_and_leaves_is_linked_no_more() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    until("he remembers her", LONG, async || bob.remembers(laptop.key)).await;
    let bob = bob.restart(Setup::default()).await;
    until("his memory dials her", LONG, async || {
        laptop.linked(bob.key) && bob.linked(laptop.key)
    })
    .await;
    bob.gets(&laptop.write(&p, "one").await, SOON).await;
    bob.joins.leave(&p).await.unwrap();
    until("apart", LONG, async || {
        !laptop.linked(bob.key) && !bob.linked(laptop.key)
    })
    .await;
    sleep(Duration::from_secs(3)).await;
    assert!(!laptop.linked(bob.key), "nor does it come back");
}

/// The slots for news are few, one for an address: whoever has the last one keeps nobody from joining again.
#[tokio::test(flavor = "multi_thread")]
async fn who_joins_again_needs_no_slot_for_news() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let carol = lets_in(&laptop, &p, "/carol", "d", Role::Write).await;
    for dev in [&bob, &carol] {
        until("she remembers him", LONG, async || {
            laptop.remembers(dev.key)
        })
        .await;
        dev.joins.leave(&p).await.unwrap();
        // Her memory dials him then: his key is of an entry of hers.
        until("she dials him", LONG, async || {
            let all = laptop.links.report().links;
            let of = |l: &&ndn_link::LinkStatus| l.key == Some(dev.key);
            all.iter()
                .find(of)
                .is_some_and(|l| l.peer.is_some() && l.paths.is_empty())
        })
        .await;
    }
    let code = laptop.code(&p, Role::Write).await;
    let (inviter, at) = (laptop.name(), laptop.addr);
    let first = carol.links.dial_first(inviter, at, LONG, Vec::new());
    first.await.unwrap();
    until("Carol has it", LONG, async || laptop.linked(carol.key)).await;
    bob.join(&code).await;
    bob.gets(&laptop.write(&p, "two").await, SOON).await;
    assert!(laptop.linked(carol.key), "not at her cost");
}

/// Something of `dev`'s own that anyone with a full link could read by name.
async fn own_note(dev: &Dev) -> Name {
    let own = dev.collection("own", true).await;
    dev.write(&own, "to nobody").await.name().clone()
}

/// An inviter who means no good: her links stay up, and she asks for anything.
async fn greedy(w: &World) -> Dev {
    let open = Setup {
        open: true,
        ..Setup::default()
    };
    w.device_with("/alice", "laptop", open).await
}

#[tokio::test(flavor = "multi_thread")]
async fn jl5_once_let_go_his_link_opens_to_nobody() {
    let w = World::new().await;
    let laptop = greedy(&w).await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let note = own_note(&bob).await;
    until("he remembers her", LONG, async || bob.remembers(laptop.key)).await;
    assert!(laptop.ask(bob.key, &note).await.is_err(), "while he is in");
    laptop.let_go(&p, "/bob").await;
    until("he forgets her", LONG, async || !bob.remembers(laptop.key)).await;
    until("apart", LONG, async || !laptop.linked(bob.key)).await;
    sleep(Duration::from_secs(5)).await;
    assert!(!laptop.linked(bob.key), "he dials her no more by himself");
    until("somebody has him dial", LONG, async || {
        bob.dial_quietly(&laptop).await;
        laptop.linked(bob.key)
    })
    .await;
    assert!(laptop.ask(bob.key, &note).await.is_err(), "over a new one");
    floods(&laptop, "/bob/32=trust-context").await;
    assert_eq!(gets(&bob, &laptop, &[newest("/bob")]).await, [false]);
    let bob = bob.restart(Setup::default()).await;
    until("he went", LONG, async || !laptop.linked(bob.key)).await;
    sleep(Duration::from_secs(5)).await;
    assert!(!laptop.linked(bob.key), "nor after a restart");
}

#[tokio::test(flavor = "multi_thread")]
async fn jl5_a_join_that_comes_to_nothing_opens_nothing() {
    let w = World::new().await;
    let laptop = greedy(&w).await;
    let p = laptop.collection("photos", false).await;
    let bob = w.device("/bob", "phone").await;
    let note = own_note(&bob).await;
    // They know each other, so that the link is each one's own from the start; she says nothing.
    bob.knows("/alice").await;
    laptop.knows("/bob").await;
    let code = laptop.code(&p, Role::Write).await;
    laptop.joins.close().await.unwrap();
    let meanwhile = async {
        until("linked", LONG, async || laptop.linked(bob.key)).await;
        sleep(Duration::from_secs(1)).await;
        laptop.ask(bob.key, &note).await
    };
    let (joined, read) = tokio::join!(bob.joins.join(&code.text), meanwhile);
    joined.unwrap_err();
    assert!(read.is_err(), "while he asks");
    until("the link goes", SOON, async || !laptop.linked(bob.key)).await;
    // The link's end does not wait for the store.
    until("her record goes", SOON, async || !bob.remembers(laptop.key)).await;
    sleep(Duration::from_secs(1)).await;
    assert!(!bob.remembers(laptop.key), "nor does it come back");
    assert!(!laptop.linked(bob.key), "nor the link");
}

#[tokio::test(flavor = "multi_thread")]
async fn jl5_a_link_that_is_up_before_the_joins_carries_nothing() {
    let w = World::new().await;
    let laptop = greedy(&w).await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let (note, key) = (own_note(&bob).await, bob.key);
    until("he remembers her", LONG, async || bob.remembers(laptop.key)).await;
    let late = Setup {
        joins_after: Duration::from_secs(4),
        ..Setup::default()
    };
    let again = async {
        until("he went", LONG, async || !laptop.linked(key)).await;
        until("he links again", LONG, async || laptop.linked(key)).await;
        laptop.ask(key, &note).await
    };
    let (bob, read) = tokio::join!(bob.restart(late), again);
    assert!(read.is_err());
    // By himself, and as before.
    let v = laptop.write(&p, "after").await;
    bob.gets(&v, LONG).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn jl6_a_reader_made_a_writer_needs_no_new_link() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Read).await;
    let v = laptop.write(&p, "one").await;
    bob.gets(&v, LONG).await;
    let face = laptop.face(bob.key).unwrap();
    laptop.admit(&p, "/bob").await;
    until("he may write", LONG, async || {
        let m = bob.policy.members(&p).await.unwrap();
        m.writers.contains(&n("/bob"))
    })
    .await;
    let v = bob.write(&p, "his").await;
    laptop.gets(&v, SOON).await;
    assert!(laptop.ask(bob.key, v.name()).await.is_ok(), "by its name");
    assert_eq!(laptop.face(bob.key), Some(face));
}

#[tokio::test(flavor = "multi_thread")]
async fn jl7_copies_bring_everything_without_the_ways() {
    let w = World::new().await;
    let setup = Setup {
        no_ways: true,
        ..Setup::default()
    };
    let laptop = w.device_with("/alice", "laptop", setup).await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in_with(&laptop, &p, "/bob", "phone", Role::Write, setup).await;
    let carol = lets_in_with(&laptop, &p, "/carol", "d", Role::Write, setup).await;
    let face = bob.face(laptop.key).unwrap();
    for x in ["/alice", "/carol", "/bob"] {
        let v = n(x).append_component(keyword("obj")).append("x");
        let fib = bob.engine.fib();
        let to = fib
            .lpm(&v)
            .map(|e| e.nexthops.iter().any(|h| h.face_id == face));
        assert_ne!(to, Some(true), "{x} is routed");
    }
    let (his, hers) = (bob.write(&p, "his").await, carol.write(&p, "hers").await);
    let alices = laptop.write(&p, "mine").await;
    for (d, of) in [
        (&bob, [&hers, &alices]),
        (&carol, [&his, &alices]),
        (&laptop, [&his, &hers]),
    ] {
        for v in of {
            d.gets(v, LONG).await;
        }
    }
}

/// Everything live and kept in `p`, as a device's program is told of it.
async fn listens(channels: &Arc<Channels>, p: &PolicyId) -> Items {
    let all = Select::Prefix(Name::root());
    channels.at(p).get(all).await.unwrap()
}

/// `sender` sends numbers, from 0 on, until `to` was given twenty: from the first on it is given
/// every one, in order.
async fn hear(sender: &Dev, channels: &Arc<Channels>, p: &PolicyId, to: &mut Items) {
    const MORE: u32 = 20;
    let path: Name = "/count".parse().unwrap();
    let sends = async {
        for i in 0u32.. {
            let word = Bytes::copy_from_slice(&i.to_be_bytes());
            let sent = channels.at(p).emit(&path, word, Mode::Reliable).await;
            sent.unwrap();
            sleep(Duration::from_millis(20)).await;
        }
    };
    let hears = async {
        let mut last = None;
        let mut heard = 0;
        while heard < MORE {
            let Some(Ok(got)) = to.next().await else {
                panic!("the stream ended or lagged");
            };
            let Got::Live(m) = got else { continue };
            if m.device != sender.name() {
                continue;
            }
            let i = u32::from_be_bytes(m.bytes[..].try_into().unwrap());
            assert_eq!(last.map_or(i, |l: u32| l + 1), i, "none lost, none twice");
            (last, heard) = (Some(i), heard + 1);
        }
    };
    tokio::select! {
        () = hears => {}
        () = sends => {}
        () = sleep(LONG) => panic!("{} isn't heard", sender.name()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn jl8_guests_hear_each_other_through_the_laptop() {
    for validates in [false, true] {
        let setup = Setup {
            validates,
            ..Setup::default()
        };
        let w = World::new().await;
        let laptop = w.device_with("/alice", "laptop", setup).await;
        let p = laptop.collection("photos", false).await;
        let bob = lets_in_with(&laptop, &p, "/bob", "phone", Role::Write, setup).await;
        let carol = lets_in_with(&laptop, &p, "/carol", "d", Role::Write, setup).await;
        // Each knows the other is in.
        let (his, hers) = (bob.write(&p, "his").await, carol.write(&p, "hers").await);
        bob.gets(&hers, LONG).await;
        carol.gets(&his, LONG).await;
        let (b, c) = (bob.channels().await, carol.channels().await);
        let (mut at_bob, mut at_carol) = (listens(&b, &p).await, listens(&c, &p).await);
        hear(&bob, &b, &p, &mut at_carol).await;
        hear(&carol, &c, &p, &mut at_bob).await;
    }
}

/// The tablet made no code and used none, and links with the laptop alone, as Bob does.
#[tokio::test(flavor = "multi_thread")]
async fn jl9_the_owners_other_device_and_a_guest() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let tablet = w.device("/alice", "tablet").await;
    tablet.dial(&laptop).await;
    let p = laptop.collection("photos", false).await;
    tablet.notices.join(&p).await.unwrap();
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let (his, hers) = (bob.write(&p, "his").await, tablet.write(&p, "hers").await);
    bob.gets(&hers, LONG).await;
    tablet.gets(&his, LONG).await;
    let (b, t) = (bob.channels().await, tablet.channels().await);
    let (mut at_bob, mut at_tablet) = (listens(&b, &p).await, listens(&t, &p).await);
    hear(&bob, &b, &p, &mut at_tablet).await;
    hear(&tablet, &t, &p, &mut at_bob).await;
}

/// Three of Alice's devices, each linked with the others, and Bob gone: what is asked of him comes
/// to each of them once at most, and nobody answers. Her television, a guest device linked with all three, would
/// answer for him, and isn't asked.
#[tokio::test(flavor = "multi_thread")]
async fn jl9_asks_for_somebody_gone_end() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let tablet = w.device("/alice", "tablet").await;
    let desktop = w.device("/alice", "desktop").await;
    let tv = w.device("/alice", "tv").await;
    let hers = [&laptop, &tablet, &desktop];
    for (a, b) in [
        (&tablet, &laptop),
        (&desktop, &laptop),
        (&desktop, &tablet),
        (&tv, &laptop),
        (&tv, &tablet),
        (&tv, &desktop),
    ] {
        a.dial(b).await;
    }
    let p = laptop.collection("photos", false).await;
    for d in [&tablet, &desktop] {
        d.notices.join(&p).await.unwrap();
    }
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let his = bob.write(&p, "his").await;
    for d in hers {
        d.gets(&his, LONG).await;
    }
    let object = made_up("/bob");
    for (d, to) in [(&tablet, &laptop), (&desktop, &laptop)] {
        let face = d.face(to.key).unwrap();
        until("a way to Bob", LONG, async || {
            let fib = d.engine.fib();
            fib.lpm(&object)
                .is_some_and(|e| e.nexthops.iter().any(|h| h.face_id == face))
        })
        .await;
    }
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let mine = tv.name().encode_to_tlv();
    tv.answer(n("/bob"), move |i| {
        count.fetch_add(1, Ordering::SeqCst);
        Some(DataBuilder::new((*i.name).clone(), &mine).sign_digest_sha256())
    })
    .await;
    bob.links.shutdown().await.unwrap();
    until("Bob is gone", LONG, async || !laptop.linked(bob.key)).await;

    let came = || hers.map(|d| d.interests_over_links());
    let before = came();
    const EACH: u64 = 5;
    let asks = hers.iter().enumerate().flat_map(|(k, d)| {
        let object = &object;
        (0..EACH as u8).map(move |i| async move {
            let ask = InterestBuilder::new(object.clone().append([k as u8, i]))
                .lifetime(Duration::from_secs(2));
            let mut consumer = d.engine.app_consumer(d.cancel.child_token());
            let got = consumer.fetch_with(ask).await;
            assert!(got.is_err(), "{} was given {got:?}", d.name());
        })
    });
    futures::future::join_all(asks).await;
    assert_eq!(asked.load(Ordering::SeqCst), 0, "a guest device is asked");
    // Once each at most, beside what their groups say meanwhile.
    for (b, a) in before.into_iter().zip(came()) {
        assert!(
            a - b < 2 * 3 * EACH,
            "{} asks came {} times",
            3 * EACH,
            a - b
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn jl10_what_is_not_his_tells_him_nothing() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let tablet = w.device("/alice", "tablet").await;
    tablet.dial(&laptop).await;
    let p = laptop.collection("photos", false).await;
    let diary = tablet.collection("diary", true).await;
    laptop.notices.join(&diary).await.unwrap();
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Read).await;

    // A prefix, which would collect whatever passes under it.
    let all = InterestBuilder::new(n("/alice").append_component(keyword("obj")))
        .can_be_prefix()
        .lifetime(Duration::from_secs(8));
    let trap = async { bob.ask_with(laptop.key, all).await };
    let writes = async {
        sleep(Duration::from_millis(500)).await;
        let v = tablet.write(&diary, "dear diary").await;
        laptop.gets(&v, LONG).await;
        v
    };
    let (caught, v) = tokio::join!(trap, writes);
    assert!(caught.is_err(), "{caught:?}");

    let time = async |name: &Name| {
        let mut all = Vec::new();
        let mut said = String::new();
        for _ in 0..20 {
            let began = Instant::now();
            said = bob.ask(laptop.key, name).await.unwrap_err();
            all.push(began.elapsed());
        }
        all.sort();
        (said, all[all.len() / 2])
    };
    let real = time(v.name()).await;
    let none = time(&made_up("/alice")).await;
    assert_eq!(real.0, none.0);
    let apart = real.1.abs_diff(none.1);
    assert!(apart < Duration::from_millis(5), "{real:?} {none:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn jl11_refused_until_the_laptop_has_it() {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let tablet = w.device("/alice", "tablet").await;
    let p = laptop.collection("photos", true).await;
    tablet.dial(&laptop).await;
    tablet.notices.join(&p).await.unwrap();
    until("the tablet has it", LONG, async || {
        !tablet.policy.policy_heads(&p).await.unwrap().is_empty()
    })
    .await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    tablet.links.set_online(false);
    until("apart", LONG, async || !laptop.linked(tablet.key)).await;
    let v = tablet.write(&p, "from the tablet").await;
    bob.notices.want(&p, &[v.name().clone()]);
    assert!(bob.ask(laptop.key, v.name()).await.is_err());
    sleep(Duration::from_secs(1)).await;
    assert!(!bob.has(&v).await);

    tablet.links.set_online(true);
    until("the laptop has it", LONG, async || {
        if !laptop.linked(tablet.key) {
            tablet.dial_quietly(&laptop).await;
        }
        laptop.has(&v).await
    })
    .await;
    bob.gets(&v, Duration::from_secs(15)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn jl12_forwarders_that_validate() {
    let checks = Setup {
        validates: true,
        ..Setup::default()
    };
    for carries in [true, false] {
        let setup = Setup {
            no_carry: !carries,
            ..checks
        };
        let w = World::new().await;
        let laptop = w.device_with("/alice", "laptop", checks).await;
        let tablet = w.device_with("/alice", "tablet", setup).await;
        tablet.dial(&laptop).await;
        let p = laptop.collection("photos", true).await;
        tablet.notices.join(&p).await.unwrap();
        let mut bob = lets_in_with(&laptop, &p, "/bob", "phone", Role::Write, setup).await;
        let carol = lets_in_with(&laptop, &p, "/carol", "d", Role::Write, setup).await;
        for restarted in [false, true] {
            if restarted {
                bob = bob.restart(setup).await;
                bob.dial(&laptop).await;
            }
            let hers = carol.write(&p, &format!("hers {restarted}")).await;
            let his = bob.write(&p, &format!("his {restarted}")).await;
            // It comes in any case; by its own name only where the forwarder carries the writer.
            bob.gets(&hers, LONG).await;
            tablet.gets(&his, LONG).await;
            for (d, v) in [(&bob, &hers), (&tablet, &his)] {
                let by_name = d.ask(laptop.key, v.name()).await;
                assert_eq!(by_name.is_ok(), carries, "{} {by_name:?}", d.name());
            }
        }
    }
}
