//! wy1–wy5 and wy11 of join.md, as far as links go: each device of a person may link for what the
//! person shares, whichever of them was let in by a code.

use std::time::Duration;

use ndn_link::NotDialled;
use ndn_policy::PolicyId;
use tokio::time::sleep;

use super::world::{DAVES, Dev, LONG, Setup, World, until};
use super::{Role, SOON, lets_in};

/// Bob's laptop, linked with his phone alone, has what the phone joined.
async fn bobs_laptop(phone: &Dev, p: &PolicyId, setup: Setup) -> Dev {
    let laptop = phone.world.device_with("/bob", "laptop", setup).await;
    laptop.dial(phone).await;
    let v = phone.write(p, "from the phone").await;
    laptop.has_by_index(p).await;
    laptop.gets(&v, LONG).await;
    laptop
}

async fn away(dev: &Dev, from: &Dev) {
    dev.links.set_online(false);
    until("away", LONG, async || !from.linked(dev.key)).await;
}

fn not_now(r: Result<(), NotDialled>) -> bool {
    matches!(r, Err(NotDialled::NotNow(_)))
}

/// The phone that joined is off, and no relay: the laptop links by itself, and both hear each other.
#[tokio::test(flavor = "multi_thread")]
async fn wy1_the_laptop_links_for_what_the_phone_joined() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let phone = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let laptop = bobs_laptop(&phone, &p, Setup::default()).await;
    away(&phone, &ann).await;
    until("dialled", LONG, async || {
        laptop.dial_known(&ann).await.is_ok()
    })
    .await;
    until("linked", LONG, async || ann.linked(laptop.key)).await;
    laptop.gets(&ann.write(&p, "hers").await, SOON).await;
    ann.gets(&laptop.write(&p, "his").await, SOON).await;
    assert!(laptop.dial_known(&ann).await.is_ok(), "linked already");

    // Remembered as one that dialled in; after a break they link by themselves.
    until("remembered", LONG, async || {
        laptop.remembers(ann.key) && ann.remembers(laptop.key)
    })
    .await;
    laptop.links.set_online(false);
    until("apart", LONG, async || !ann.linked(laptop.key)).await;
    laptop.links.set_online(true);
    until("again", LONG, async || ann.linked(laptop.key)).await;
    laptop.gets(&ann.write(&p, "again").await, SOON).await;
}

/// A code of its own doesn't keep a device from what its person joined with another.
#[tokio::test(flavor = "multi_thread")]
async fn wy1_a_code_of_its_own_beside_it() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let q = ann.collection("songs", false).await;
    let phone = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let laptop = lets_in(&ann, &q, "/bob", "laptop", Role::Write).await;
    laptop.dial(&phone).await;
    laptop.has_by_index(&p).await;
    let v = phone.write(&p, "from the phone").await;
    laptop.gets(&v, LONG).await;
    away(&phone, &ann).await;
    for of in [&p, &q] {
        laptop.gets(&ann.write(of, "hers").await, LONG).await;
        ann.gets(&laptop.write(of, "his").await, LONG).await;
    }
}

/// So many devices of a person link at once; one more is refused while each of them is in use.
#[tokio::test(flavor = "multi_thread")]
async fn eight_devices_of_a_person_link_at_once() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let mut his = vec![lets_in(&ann, &p, "/dave", DAVES[0], Role::Read).await];
    for d in &DAVES[1..DAVES.len() - 1] {
        let dev = w.device("/dave", d).await;
        dev.has_by_index(&p).await;
        until("its turn", LONG, async || {
            dev.dial_quietly(&ann).await;
            ann.linked(dev.key)
        })
        .await;
        his.push(dev);
    }
    let one_more = w.device("/dave", DAVES[DAVES.len() - 1]).await;
    one_more.has_by_index(&p).await;
    for _ in 0..3 {
        one_more.dial_quietly(&ann).await;
        assert!(!ann.linked(one_more.key));
        assert!(his.iter().all(|d| ann.linked(d.key)));
    }
}

/// wy6: with no link of its own the laptop asks live, and is asked, through the phone.
#[tokio::test(flavor = "multi_thread")]
async fn wy6_live_through_the_other_device() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let phone = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let laptop = bobs_laptop(&phone, &p, Setup::default()).await;
    let v = ann.write(&p, "hers").await;
    laptop.gets(&v, SOON).await;
    ann.gets(&laptop.write(&p, "his").await, SOON).await;
    assert!(!laptop.linked(ann.key));
}

/// The device that made the code is gone: her other one does as well.
#[tokio::test(flavor = "multi_thread")]
async fn wy3_the_owners_other_device_does_as_well() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let bob = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let tablet = w.device("/alice", "tablet").await;
    tablet.knows("/bob").await;
    tablet.dial(&ann).await;
    tablet.has_by_index(&p).await;
    tablet.gets(&ann.write(&p, "one").await, LONG).await;
    // It has the list's key by now too.
    ann.gets(&tablet.write(&p, "hers too").await, LONG).await;
    away(&ann, &bob).await;
    until("dialled", LONG, async || {
        bob.dial_known(&tablet).await.is_ok()
    })
    .await;
    bob.gets(&tablet.write(&p, "from the tablet").await, SOON)
        .await;
    tablet.gets(&bob.write(&p, "his").await, SOON).await;
}

/// Who gets nothing by it: a guest's device, a member of the other, somebody of whom nothing is shared.
#[tokio::test(flavor = "multi_thread")]
async fn wy4_who_shares_nothing_gets_no_link() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let phone = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let carol = lets_in(&ann, &p, "/carol", "d", Role::Read).await;
    until("each is in", LONG, async || {
        ann.linked(phone.key) && ann.linked(carol.key)
    })
    .await;
    // Codes let strangers ask for a day; this is about who is known.
    let tv = w.device("/bob", "tv").await;
    tv.knows("/alice").await;
    tv.has_by_index(&p).await;
    let mallory = w.device("/mallory", "d").await;
    mallory.knows("/alice").await;
    ann.knows("/mallory").await;
    assert!(not_now(mallory.dial_known(&ann).await), "he is in nothing");
    for (dev, what) in [(&tv, "a guest's"), (&mallory, "a stranger's")] {
        dev.dial_quietly(&ann).await;
        let sees = ann.links.report().links;
        let of = sees.iter().find(|l| l.key == Some(dev.key));
        assert!(of.is_none_or(|l| l.granted.is_none()), "{what}");
        let v = ann.write(&p, what).await;
        assert!(dev.ask(ann.key, v.name()).await.is_err(), "{what}");
    }
    // Carol and Bob are both in, and neither owns it.
    for d in [&carol, &phone] {
        for person in ["/bob", "/carol"] {
            d.knows(person).await;
        }
    }
    assert!(not_now(carol.dial_known(&phone).await));
    carol.dial_quietly(&phone).await;
    let v = phone.write(&p, "his").await;
    assert!(carol.ask(phone.key, v.name()).await.is_err());
}

/// Let go, a person is so on each device, which is told, and gets nothing more by any.
#[tokio::test(flavor = "multi_thread")]
async fn wy4_let_go_on_each_device() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let phone = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let laptop = bobs_laptop(&phone, &p, Setup::default()).await;
    until("dialled", LONG, async || {
        laptop.dial_known(&ann).await.is_ok()
    })
    .await;
    // Each by its own link.
    phone.links.set_online(false);
    until("apart", LONG, async || !laptop.linked(phone.key)).await;
    ann.let_go(&p, "/bob").await;
    let bob = super::n("/bob");
    let knows = async |d: &Dev| d.policy.removed(&p).await.unwrap().contains(&bob);
    until("the laptop is told", LONG, async || knows(&laptop).await).await;
    until("its link ends", LONG, async || !ann.linked(laptop.key)).await;
    let v = ann.write(&p, "without him").await;
    sleep(Duration::from_secs(1)).await;
    assert!(!laptop.has(&v).await);
    until("nothing is shared", LONG, async || {
        not_now(laptop.dial_known(&ann).await)
    })
    .await;
    phone.links.set_online(true);
    until("the phone is told too", LONG, async || knows(&phone).await).await;
}

/// wy11: what a person left gives no link: another device of theirs dials no more, and the one up ends.
#[tokio::test(flavor = "multi_thread")]
async fn wy11_what_was_left_gives_no_link() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let phone = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let laptop = bobs_laptop(&phone, &p, Setup::default()).await;
    until("dialled", LONG, async || {
        laptop.dial_known(&ann).await.is_ok()
    })
    .await;
    // The index still names it.
    laptop.joins.rests([p.clone()].into()).await;
    until("the link ends", LONG, async || !laptop.linked(ann.key)).await;
    assert!(not_now(laptop.dial_known(&ann).await));
}

/// wy5: a place to try takes nobody's place among those remembered.
#[tokio::test(flavor = "multi_thread")]
async fn wy5_a_device_told_of_pushes_nobody_out() {
    let w = World::new().await;
    let ann = w.device("/alice", "laptop").await;
    let p = ann.collection("photos", false).await;
    let phone = lets_in(&ann, &p, "/bob", "phone", Role::Write).await;
    let one = Setup {
        remembers: 1,
        ..Setup::default()
    };
    let laptop = bobs_laptop(&phone, &p, one).await;
    until("remembered", LONG, async || laptop.remembers(phone.key)).await;
    until("dialled", LONG, async || {
        laptop.dial_known(&ann).await.is_ok()
    })
    .await;
    laptop.gets(&ann.write(&p, "hers").await, SOON).await;
    sleep(Duration::from_secs(1)).await;
    assert!(laptop.remembers(phone.key) && !laptop.remembers(ann.key));
}
