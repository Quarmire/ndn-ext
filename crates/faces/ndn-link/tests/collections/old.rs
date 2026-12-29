//! Links to the inviter of an old space (`/<O>/32=data/…`), on a device that serves collections too
//! (ndn-link.md §8.10): what a link this device dialled carries goes by the entries of its key.

use std::sync::Arc;
use std::time::Duration;

use ndn_join::Role;
use ndn_link::{Introductions, LinkHints};
use ndn_packet::Name;
use ndn_packet::encode::DataBuilder;
use tokio::time::sleep;

use super::{SOON, greedy, lets_in, own_note};
use crate::people::n;
use crate::world::{Dev, LONG, Setup, World, keyword, until};

const NOTEBOOK: &str = "/alice/32=data/notebook";

/// The invitations of old spaces: what lies under a space's name is its own.
struct Spaces;

impl Introductions for Spaces {
    fn open(&self) -> bool {
        false
    }
    fn carries(&self, _: &Name) -> bool {
        false
    }
    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        name.has_prefix(folder)
    }
    fn departure_carries(&self, _: &Name, _: &Name) -> bool {
        false
    }
}

fn hints(dev: &Dev) -> LinkHints {
    LinkHints::new(Arc::clone(&dev.links))
}

/// `dev` is in the notebook, which the device of `by` let it into.
fn is_in(dev: &Dev, by: &Dev) {
    hints(dev).grant(&ndn_invite::Grant {
        key: by.key.0,
        namespaces: vec![n("/alice")],
        folder: n(NOTEBOOK),
        role: ndn_invite::Role::Writer,
        until: None,
    });
}

fn is_out(dev: &Dev, by: &Dev) {
    hints(dev).revoke_grant(&by.key.0, &n(NOTEBOOK));
}

/// The setup of a live channel of `dev`, as another device asks for it.
fn live(dev: &Dev) -> Name {
    dev.name().append_component(keyword("chan")).append("x")
}

/// `dev` answers for its channels, and holds a part of the notebook.
async fn answers(dev: &Dev) {
    for prefix in [dev.name().append_component(keyword("chan")), n(NOTEBOOK)] {
        dev.answer(prefix, |i| {
            Some(DataBuilder::new((*i.name).clone(), b"x").sign_digest_sha256())
        })
        .await;
    }
}

/// What the laptop gets of Bob's phone over their link: his live channel, something of his own,
/// and a part of the notebook.
async fn reads(laptop: &Dev, bob: &Dev, note: &Name) -> [bool; 3] {
    let part = n(NOTEBOOK).append("part");
    let mut got = [false; 3];
    for (got, name) in got.iter_mut().zip([&live(bob), note, &part]) {
        *got = laptop.ask(bob.key, name).await.is_ok();
    }
    got
}

const ALL: [bool; 3] = [true; 3];
const NONE: [bool; 3] = [false; 3];

/// Bob's phone and Alice's laptop, whose links take whoever comes, know each other.
async fn pair(w: &World) -> (Dev, Dev, Name) {
    let laptop = greedy(w).await;
    let bob = w.device("/bob", "phone").await;
    bob.knows("/alice").await;
    laptop.knows("/bob").await;
    let note = own_note(&bob).await;
    answers(&bob).await;
    (laptop, bob, note)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_spaces_inviter_reads_all_and_after_it_nothing() {
    let w = World::new().await;
    let (laptop, bob, note) = pair(&w).await;
    is_in(&bob, &laptop);
    bob.dial(&laptop).await;
    assert_eq!(reads(&laptop, &bob, &note).await, ALL);
    until("he remembers her", LONG, async || bob.remembers(laptop.key)).await;

    let bob = bob.restart(Setup::default()).await;
    answers(&bob).await;
    until("he went", LONG, async || !laptop.linked(bob.key)).await;
    sleep(Duration::from_secs(3)).await;
    assert!(!bob.linked(laptop.key), "before he is told of the space");
    is_in(&bob, &laptop);
    until("he links by himself", SOON, async || laptop.linked(bob.key)).await;
    assert_eq!(reads(&laptop, &bob, &note).await, ALL, "with the role");
    bob.links.set_introductions(Arc::new(Spaces));
    assert_eq!(reads(&laptop, &bob, &note).await, ALL, "without it");

    is_out(&bob, &laptop);
    assert!(laptop.linked(bob.key));
    assert_eq!(reads(&laptop, &bob, &note).await, NONE);
    let bob = bob.restart(Setup::default()).await;
    until("he went", LONG, async || !laptop.linked(bob.key)).await;
    sleep(Duration::from_secs(3)).await;
    assert!(!laptop.linked(bob.key), "he dials her no more by himself");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_space_that_ends_during_the_dial_opens_nothing() {
    let w = World::new().await;
    let (laptop, bob, note) = pair(&w).await;
    for after in [0, 1, 3, 10] {
        is_in(&bob, &laptop);
        let ends = async {
            sleep(Duration::from_millis(after)).await;
            is_out(&bob, &laptop);
        };
        tokio::join!(bob.dial(&laptop), ends);
        assert_eq!(reads(&laptop, &bob, &note).await, NONE, "after {after} ms");
        bob.links.undial_by_key(laptop.key, "the next");
        until("apart", LONG, async || !laptop.linked(bob.key)).await;
    }
}

/// Bob lends her a folder of his: that is no space of hers, and her link to him stays narrow once
/// she lets him go of her collection.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_lent_to_her_opens_only_itself() {
    let w = World::new().await;
    let laptop = greedy(&w).await;
    let p = laptop.collection("photos", false).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Read).await;
    let note = own_note(&bob).await;
    answers(&bob).await;
    let lent = n("/bob/32=data/lent");
    bob.answer(lent.clone(), |i| {
        Some(DataBuilder::new((*i.name).clone(), b"x").sign_digest_sha256())
    })
    .await;
    let hints = hints(&bob);
    bob.links.set_introductions(Arc::new(Spaces));
    hints.serve_collections(Arc::new(bob.joins.surface()));
    hints.grant(&ndn_invite::Grant {
        key: laptop.key.0,
        namespaces: vec![n("/alice")],
        folder: lent.clone(),
        role: ndn_invite::Role::Reader,
        until: None,
    });
    laptop.let_go(&p, "/bob").await;
    until("the folder alone", LONG, async || {
        let all = bob.links.grants();
        all.len() == 1 && all[0].folder == lent
    })
    .await;
    let own = laptop.ask(bob.key, &lent.append("part")).await;
    assert!(own.is_ok(), "{own:?}");
    // A folder's owner is asked for live channels too (§8.7).
    let got = reads(&laptop, &bob, &note).await;
    assert_eq!(got, [true, false, false]);
}

#[tokio::test(flavor = "multi_thread")]
async fn beside_a_collection_an_old_space_adds_its_own_and_live_channels() {
    let w = World::new().await;
    let laptop = greedy(&w).await;
    let p = laptop.collection("photos", false).await;
    // A reader: of a writer the collection itself lets her ask for live channels.
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Read).await;
    let note = own_note(&bob).await;
    answers(&bob).await;
    assert_eq!(reads(&laptop, &bob, &note).await, NONE);
    let face = laptop.face(bob.key);

    // The old spaces' invitations were served before the collections.
    let both = [true, false, true];
    let hints = hints(&bob);
    bob.links.set_introductions(Arc::new(Spaces));
    is_in(&bob, &laptop);
    assert_eq!(reads(&laptop, &bob, &note).await, both, "without the role");
    hints.serve_collections(Arc::new(bob.joins.surface()));
    assert_eq!(reads(&laptop, &bob, &note).await, both, "with it");
    // Another's name isn't given by either.
    laptop
        .answer(n("/carol"), |i| {
            Some(DataBuilder::new((*i.name).clone(), b"x").sign_digest_sha256())
        })
        .await;
    assert!(bob.ask(laptop.key, &n("/carol/32=obj/x")).await.is_err());

    is_out(&bob, &laptop);
    assert_eq!(reads(&laptop, &bob, &note).await, NONE, "the space is over");
    let v = laptop.write(&p, "still in").await;
    bob.gets(&v, LONG).await;

    is_in(&bob, &laptop);
    laptop.let_go(&p, "/bob").await;
    until("the space alone", LONG, async || {
        reads(&laptop, &bob, &note).await == ALL
    })
    .await;
    assert_eq!(laptop.face(bob.key), face, "over the same link");
    is_out(&bob, &laptop);
    assert_eq!(reads(&laptop, &bob, &note).await, NONE, "both are over");
}
